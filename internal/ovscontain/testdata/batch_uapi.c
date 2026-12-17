/* Independent Linux UAPI wire fixture only. Does not open a socket. */
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_hook.h>
#include <linux/netlink.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
static unsigned char b[1024] __attribute__((aligned(8)));
static size_t at;
static unsigned seq = 7;
static const char *table = "fnr_fence_2b10449264b580ed4636a7413474c19643053e705e5099beb037f4e85fee81a0";
static struct nlmsghdr *start(unsigned type, unsigned flags, int batch) {
    struct nlmsghdr *n = (void *)(b + at);
    n->nlmsg_type = batch ? type : (NFNL_SUBSYS_NFTABLES<<8) | type;
    n->nlmsg_flags = NLM_F_REQUEST | flags;
    n->nlmsg_seq = seq++;
    struct nfgenmsg *gen = NLMSG_DATA(n);
    gen->nfgen_family = batch ? AF_UNSPEC : NFPROTO_NETDEV;
    gen->version = NFNETLINK_V0;
    gen->res_id = batch ? htons(NFNL_SUBSYS_NFTABLES) : 0;
    at += NLMSG_LENGTH(sizeof(*gen));
    return n;
}
static void finish(struct nlmsghdr *n) {
    n->nlmsg_len = (b + at) - (unsigned char *)n;
}
static struct nlattr *attribute(unsigned type, const void *p, unsigned sz) {
    struct nlattr *a = (void *)(b+at);
    a->nla_type=type;
    a->nla_len=NLA_HDRLEN+sz;
    if(sz) memcpy(b+at+NLA_HDRLEN,p,sz);
    at+=NLA_ALIGN(a->nla_len);
    return a;
}
static void number(unsigned k,unsigned v) { v=htonl(v);attribute(k,&v,sizeof(v)); }
static void name(unsigned k,const char *s) { attribute(k,s,strlen(s)+1); }
int main(void) {
    _Static_assert(NFNLA_HOOK_CHAIN_INFO == 6 && NFNLA_HOOK_INFO_DESC == 1 && NFNLA_HOOK_INFO_TYPE == 2, "hook");
    _Static_assert(NFNLA_CHAIN_FAMILY == 2 && NFNLA_CHAIN_NAME == 3 && NFNLA_CHAIN_TABLE == 1, "desc");
    _Static_assert(NFTA_CHAIN_FLAGS == 10 && NFT_CHAIN_BASE == 1 && NFTA_CHAIN_USE == 6, "chain");
    _Static_assert(NFTA_TABLE_OWNER == 7 && NFTA_TABLE_USE == 3, "table");
    _Static_assert(NFT_MSG_GETGEN == 16 && NFT_MSG_NEWGEN == 15, "generation");
    _Static_assert(NFNL_SUBSYS_HOOK == 12 && NFNL_MSG_HOOK_GET == 0, "family");
    const unsigned excl=NLM_F_EXCL|NLM_F_CREATE;
    struct nlmsghdr *n=start(NFNL_MSG_BATCH_BEGIN,0,1);
    number(NFNL_BATCH_GENID,0x10203040);
    finish(n);
    n=start(NFT_MSG_NEWTABLE,excl,0);
    name(NFTA_TABLE_NAME,table);
    number(NFTA_TABLE_FLAGS,NFT_TABLE_F_OWNER|NFT_TABLE_F_PERSIST);
    finish(n);
    for(int h=NF_NETDEV_INGRESS;h<=NF_NETDEV_EGRESS;h++){
        n=start(NFT_MSG_NEWCHAIN,excl,0);
        name(NFTA_CHAIN_TABLE,table);
        name(NFTA_CHAIN_NAME,h==NF_NETDEV_INGRESS?"from_guest":"to_guest");
        name(NFTA_CHAIN_TYPE,"filter");
        struct nlattr *hook=attribute(NLA_F_NESTED|NFTA_CHAIN_HOOK,NULL,0);
        number(NFTA_HOOK_HOOKNUM,h);
        number(NFTA_HOOK_PRIORITY,INT_MIN);
        name(NFTA_HOOK_DEV,"frabcdef563412");
        hook->nla_len=b+at-(unsigned char *)hook;
        number(NFTA_CHAIN_POLICY,NF_DROP);
        finish(n);
    }
    n=start(NFNL_MSG_BATCH_END,NLM_F_ACK,1);
    finish(n);
    assert(at==508);
    return fwrite(b,1,at,stdout)==at ? 0 : 1;
}
