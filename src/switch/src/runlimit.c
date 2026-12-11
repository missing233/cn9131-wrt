/* Bounded local subprocess runner. No shell parsing; arguments are literal.
 * For controller-owned commands, not a sandbox for hostile executables.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t interrupted;
static void on_signal(int sig) { interrupted=sig; }
static long long now_ms(void) {
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)) _exit(125);
 return (long long)t.tv_sec*1000+t.tv_nsec/1000000;
}
static long number(const char *s,long lo,long hi) {
 char *end;errno=0;long n=strtol(s,&end,10);
 if(errno || *end || !*s || n<lo || n>hi) {fprintf(stderr,"invalid numeric limit\n");exit(125);}
 return n;
}
static void stop_group(pid_t child,int sig) {
 kill(-child,sig);kill(child,sig); /* Also cover the pre-setsid race. */
}
static void stop_adopted(void) {
 char path[96];snprintf(path,sizeof(path),"/proc/self/task/%ld/children",(long)getpid());
 FILE *f=fopen(path,"r");
 if(f) {
  long p;while(fscanf(f,"%ld",&p)==1) if(p>1) {kill(-(pid_t)p,SIGKILL);kill((pid_t)p,SIGKILL);}
  fclose(f);return;
 }
 /* SFOS does not expose task/children (CONFIG_CHECKPOINT_RESTORE). Read
  * direct parent IDs from proc stat instead; never signal unrelated PIDs. */
 DIR *d=opendir("/proc");if(!d)return;struct dirent *e;
 while((e=readdir(d))) {
  char *end;long p=strtol(e->d_name,&end,10);if(*end || p<=1)continue;
  snprintf(path,sizeof(path),"/proc/%ld/stat",p);f=fopen(path,"r");if(!f)continue;
  char statbuf[1024];char *got=fgets(statbuf,sizeof(statbuf),f);fclose(f);if(!got)continue;
  char *close=strrchr(statbuf,')');char state;long ppid;
  if(close && sscanf(close+1," %c %ld",&state,&ppid)==2 && ppid==(long)getpid()) {
   kill(-(pid_t)p,SIGKILL);kill((pid_t)p,SIGKILL);
  }
 }
 closedir(d);
}
int main(int argc,char **argv) {
 int wait_descendants=argc>1 && !strcmp(argv[1],"--wait-descendants");
 if(wait_descendants) {argv++;argc--;}
 if(argc<5 || strcmp(argv[3],"--") || argv[4][0]!='/') {
  fprintf(stderr,"Usage: runlimit [--wait-descendants] timeout-ms output-limit -- /absolute/program [args...]\n");return 125;
 }
 long timeout=number(argv[1],10,600000),limit=number(argv[2],1,16777216);
 if(prctl(PR_SET_CHILD_SUBREAPER,1)) {perror("subreaper");return 125;}
 int pipes[2];if(pipe2(pipes,O_CLOEXEC)) {perror("pipe");return 125;}
 struct sigaction sa={0};sa.sa_handler=on_signal;sigemptyset(&sa.sa_mask);
 sigaction(SIGTERM,&sa,0);sigaction(SIGINT,&sa,0);sigaction(SIGHUP,&sa,0);
 signal(SIGPIPE,SIG_IGN);
 pid_t parent=getpid(),child=fork();
 if(child<0) {perror("fork");return 125;}
 if(!child) {
  close(pipes[0]);
  if(setsid()<0 || prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent) _exit(125);
  signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);signal(SIGHUP,SIG_DFL);signal(SIGPIPE,SIG_DFL);
  int null=open("/dev/null",O_RDONLY);
  if(null<0 || dup2(null,0)<0 || dup2(pipes[1],1)<0 || dup2(pipes[1],2)<0) _exit(125);
  /* Do not inherit transaction locks, management sockets or journal FDs. */
  DIR *fds=opendir("/proc/self/fd");
  if(fds) {
   int keep=dirfd(fds);struct dirent *e;
   while((e=readdir(fds))) {int fd=atoi(e->d_name);if(fd>=3 && fd!=keep)close(fd);}
   closedir(fds);
  } else {
   long maxfd=sysconf(_SC_OPEN_MAX);if(maxfd<0 || maxfd>1048576)maxfd=1048576;
   for(int fd=3;fd<maxfd;fd++) close(fd);
  }
  execv(argv[4],argv+4);perror("execv");_exit(127);
 }
 close(pipes[1]);fcntl(pipes[0],F_SETFL,fcntl(pipes[0],F_GETFL)|O_NONBLOCK);
 int outflags=fcntl(1,F_GETFL),errflags=fcntl(2,F_GETFL);
 if(outflags>=0)fcntl(1,F_SETFL,outflags|O_NONBLOCK);
 if(errflags>=0)fcntl(2,F_SETFL,errflags|O_NONBLOCK);
 long long deadline=now_ms()+timeout,stop_at=0,hard_stop=0;
 long total=0;int reason=0,status=0,done=0,eof=0,children=1;
 while(1) {
  long long now=now_ms();
  if(!reason && interrupted) reason=128+interrupted;
  if(!reason && now>=deadline) reason=124;
  if(reason && !stop_at) {stop_group(child,SIGTERM);stop_at=now;hard_stop=now+2200;}
  if(stop_at && now-stop_at>=200) {stop_group(child,SIGKILL);stop_adopted();}
  char buf[4096];ssize_t n;
  /* Limit each drain pass so a noisy child cannot starve the deadline. */
  for(int batch=0;batch<16 && !eof;batch++) {
   n=read(pipes[0],buf,sizeof(buf));
   if(!n) {eof=1;break;}
   if(n<0) {if(errno!=EAGAIN && errno!=EINTR) {reason=125;eof=1;}break;}
   long keep=n;if(total+keep>limit)keep=limit-total;
   long at=0;
   while(at<keep) {
    ssize_t w=write(1,buf+at,keep-at);
    if(w<0 && errno==EINTR)continue;
    if(w<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
     /* stdout is a pipe the caller drains at its own pace (io.popen): a full pipe is not an error. */
     long long left=deadline-now_ms();
     if(left<=0) {if(!reason)reason=124;break;}
     struct pollfd o={1,POLLOUT,0};poll(&o,1,left>100?100:(int)left);continue;
    }
    if(w<=0) {reason=125;break;}at+=w;
   }
   total+=keep;if(keep<n && !reason)reason=125;
  }
  while(1) {
   int s;pid_t p=waitpid(-1,&s,WNOHANG);
   if(p>0) {if(p==child) {done=1;status=s;}continue;}
   children=!(p<0 && errno==ECHILD);break;
  }
  if(done && children && !stop_at && !wait_descendants) {
   /* Strict mode rejects detached helpers. Optional descendant waiting
    * lets native fw3 finish finite asynchronous hotplug calls, still under
    * the original deadline, output limit and process-tree kill policy. */
   reason=reason?reason:125;stop_group(child,SIGTERM);stop_at=now;hard_stop=now+2200;
  }
  if(done && !children && eof)break;
  if(hard_stop && now>=hard_stop) {reason=125;fprintf(stderr,"unreaped subprocess after kill deadline\n");break;}
  struct pollfd pfd={pipes[0],POLLIN|POLLHUP,0};poll(&pfd,1,10);
 }
 close(pipes[0]);
 if(reason)fprintf(stderr,"runlimit stopped: %d\n",reason);
 if(outflags>=0)fcntl(1,F_SETFL,outflags);
 if(errflags>=0)fcntl(2,F_SETFL,errflags);
 if(reason)return reason;
 if(WIFEXITED(status))return WEXITSTATUS(status);
 if(WIFSIGNALED(status))return 128+WTERMSIG(status);
 return 125;
}
