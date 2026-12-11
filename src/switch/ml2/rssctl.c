/* Fixed RSS/PRS maintenance operations over the guarded resident agent. */
#include "rssctl.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int value(ml2_client *c, const char *command, long *result) {
  char *reply = NULL, *end;
  int rc = ml2_client_text(c, command, strlen(command), &reply);
  if (rc)
    return rc;
  if (strncmp(reply, "OK ", 3)) {
    free(reply);
    return -EREMOTEIO;
  }
  errno = 0;
  long n = strtol(reply + 3, &end, 10);
  if (errno || end == reply + 3 || strcmp(end, "\n") || n < 0)
    rc = -EREMOTEIO;
  else
    *result = n;
  free(reply);
  return rc;
}
/* Check the resident agent's version and wait for its PP2 gate; the caller holds the RSS lock.
 * RSS, PRS and steering are linked into the agent. */
static int attach(ml2_client *c) {
  char want[64], command[96];
  FILE *f = fopen("/opt/sophos/npu-fw/version", "r");
  if (!f)
    return -errno;
  char *got = fgets(want, sizeof want, f);
  fclose(f);
  if (!got)
    return -EIO;
  want[strcspn(want, " \t\r\n")] = 0;
  char *hello = NULL;
  int rc = ml2_client_text(c, "hello 1\n", 8, &hello);
  snprintf(command, sizeof command, "OK proto=1 lib=%s ", want);
  if (!rc && (!*want || strncmp(hello, command, strlen(command))))
    rc = -ESTALE;
  free(hello);
  if (rc)
    return rc;
  long n = 0;
  rc = value(c, "mgmt-ready\n", &n);
  if (rc || n != 1)
    return rc ? rc : -EAGAIN;
  return 0;
}
int ml2_client_steer_dump(ml2_client *c, long *bytes) {
  int rc = ml2_client_rss_lock(c);
  if (rc)
    return rc;
  if (!(rc = attach(c)) && !(rc = value(c, "steer-dump\n", bytes)) && !*bytes)
    rc = -EREMOTEIO;
  ml2_client_rss_unlock(c);
  return rc;
}
int ml2_client_rss(ml2_client *c, int parser, const char *action, unsigned mask,
                   char *output, size_t capacity) {
  if (strcmp(action, "status") && strcmp(action, "restore") &&
      strcmp(action, "apply"))
    return -EINVAL;
  if (!strcmp(action, "apply") && (!mask || mask > 31))
    return -EINVAL;
  char command[256];
  int rc = ml2_client_rss_lock(c);
  if (rc)
    return rc;
  if ((rc = attach(c)))
    goto done;
  long n = 0, state = 0;
  const char *name = parser ? "xgsprs" : "xgsrss";
  if (!strcmp(action, "restore")) {
    snprintf(command, sizeof command, "call %s_restore\n", name);
    if ((rc = value(c, command, &n)) || n) {
      if (!rc)
        rc = -EREMOTEIO;
      goto done;
    }
  } else if (!strcmp(action, "apply")) {
    snprintf(command, sizeof command, "call %s_status\n", name);
    if ((rc = value(c, command, &state)))
      goto done;
    if (state == (long)mask)
      goto report;
    if (state) {
      snprintf(command, sizeof command, "call %s_restore\n", name);
      if ((rc = value(c, command, &n)) || n) {
        if (!rc)
          rc = -EREMOTEIO;
        goto done;
      }
    }
    snprintf(command, sizeof command, "call %s_prepare %u\n", name, mask);
    if ((rc = value(c, command, &n)) || n <= 0) {
      if (!rc)
        rc = -EREMOTEIO;
      goto done;
    }
    snprintf(command, sizeof command, "call %s_apply\n", name);
    if ((rc = value(c, command, &n)) || n) {
      if (!rc)
        rc = -EREMOTEIO;
      goto done;
    }
  }
  snprintf(command, sizeof command, "call %s_status\n", name);
  if ((rc = value(c, command, &state)))
    goto done;
  if ((!strcmp(action, "restore") && state) ||
      (!strcmp(action, "apply") && state != (long)mask)) {
    rc = -EREMOTEIO;
    goto done;
  }
report:
  if (snprintf(output, capacity, "XGS_%s_RESULT=0 STATUS=%ld\n",
               parser ? "PRS" : "RSS", state) >= (int)capacity)
    rc = -EOVERFLOW;
done:
  ml2_client_rss_unlock(c);
  return rc;
}
