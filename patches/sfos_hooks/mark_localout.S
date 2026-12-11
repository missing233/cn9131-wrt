# check_update_sfos_mark_localout, patched blocks. Assembled at .text 0x17a4 (file 0x1814):
#   llvm-mc -triple=x86_64 -filetype=obj mark_localout.S
# Bytes not listed here are the vendor's. Entry state: rbx = skb, r12 = ct, ebp = ctinfo.
# A non-zero low half of skb->mark set before this hook (SO_MARK, raw table) is kept unless the
# packet is an xfrm-transformed one; the vendor DGD probe path (mark & 0xf000 == 0x1000) is unchanged.
	.text
	.set	REPLY, 0x17de - 0x17a4
	.set	EPI, 0x17d9 - 0x17a4

	cmp	$2, %ebp
	mov	0xa0(%rbx), %eax		# skb->mark
	ja	reply
	mov	0xa8(%r12), %edx		# ct->mark
common:
	test	%ax, %ax
	je	set
	testb	$4, 0x3c(%rbx)			# IPSKB_XFRM_TRANSFORMED
	jne	set
	testb	$1, 0x38(%rbx)			# IP6SKB_XFRM_TRANSFORMED
	jne	set
	cmp	$2, %ebp
	ja	epi
	jmp	dgd
set:
	mov	%dx, 0xa0(%rbx)
	.org	EPI
epi:
	.org	REPLY
reply:
	mov	0xb0(%r12), %rdx
	movzwl	0x9e(%rdx), %edx		# inmark
	jmp	common
	.byte	0x0f, 0x1f, 0x44, 0x00, 0x00	# nopl 0x0(%rax,%rax,1)
	.org	0x187f - 0x17a4
dgd:
	mov	%ah, %cl
	and	$0xf0, %cl
	cmp	$0x10, %cl
	jne	epi
	.byte	0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00	# nopw 0x0(%rax,%rax,1)
