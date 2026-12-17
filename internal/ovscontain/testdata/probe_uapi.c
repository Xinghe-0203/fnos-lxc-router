/* Linux UAPI cross-check for the two exact expressions, not a network test.
 * Prints only byte strings. Does not request privileges or open a socket. */
#include <arpa/inet.h>
#include <assert.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static unsigned char buf[8192] __attribute__((aligned(8)));
static size_t at;
static unsigned nested;
static struct nlattr *elem,*data;

static struct nlattr *put(unsigned t,const void *p,unsigned len) {
    assert(at+NLA_ALIGN(NLA_HDRLEN+len)<=sizeof(buf));
    struct nlattr *a=(void *)(buf+at);
    a->nla_type=t;
    a->nla_len=NLA_HDRLEN+len;
    if(len)memcpy(buf+at+NLA_HDRLEN,p,len);
    at+=NLA_ALIGN(a->nla_len);
    return a;
}
static struct nlattr *nest(unsigned t){return put(t|nested,NULL,0);}
static void end(struct nlattr *a){a->nla_len=buf+at-(unsigned char *)a;}
static void u32(unsigned t,uint32_t v){v=htonl(v);put(t,&v,4);}
static void str(unsigned t,const char *s){put(t,s,strlen(s)+1);}
static void begin(const char *label){
    elem=nest(NFTA_LIST_ELEM);
    str(NFTA_EXPR_NAME,label);
    data=nest(NFTA_EXPR_DATA);
}
static void done(void){end(data);end(elem);}
static void load(unsigned reg,unsigned base,unsigned offset,unsigned size) {
    begin("payload");
    u32(NFTA_PAYLOAD_DREG,reg);
    u32(NFTA_PAYLOAD_BASE,base);
    u32(NFTA_PAYLOAD_OFFSET,offset);
    u32(NFTA_PAYLOAD_LEN,size);
    done();
}
static void cmp(unsigned op,uint64_t stamp){
    begin("cmp");
    u32(NFTA_CMP_SREG,NFT_REG_2);
    u32(NFTA_CMP_OP,op);
    struct nlattr *d=nest(NFTA_CMP_DATA);
    uint32_t parts[2]={htonl(stamp>>32),htonl((uint32_t)stamp)};
    put(NFTA_DATA_VALUE,parts,sizeof(parts));
    end(d);
    done();
}
static void rules(int h) {
    begin("meta");
    u32(NFTA_META_KEY,NFT_META_TIME_NS);
    u32(NFTA_META_DREG,NFT_REG_1);
    done();
    begin("byteorder");
    u32(NFTA_BYTEORDER_SREG,NFT_REG_1);
    u32(NFTA_BYTEORDER_DREG,NFT_REG_2);
    u32(NFTA_BYTEORDER_OP,NFT_BYTEORDER_HTON);
    u32(NFTA_BYTEORDER_LEN,8);
    u32(NFTA_BYTEORDER_SIZE,8);
    done();
    cmp(NFT_CMP_GTE,1797400000123456789ULL);
    cmp(NFT_CMP_LT,1797400030123456789ULL);
    load(NFT_REG_1,NFT_PAYLOAD_LL_HEADER,0,14);
    load(NFT_REG_2,NFT_PAYLOAD_NETWORK_HEADER,0,1);
    load(NFT_REG32_05,NFT_PAYLOAD_NETWORK_HEADER,6,2);
    load(NFT_REG32_06,NFT_PAYLOAD_NETWORK_HEADER,9,1);
    load(NFT_REG32_07,NFT_PAYLOAD_NETWORK_HEADER,12,12);
    load(NFT_REG32_10,NFT_PAYLOAD_NETWORK_HEADER,40,20);
    begin("meta");
    u32(NFTA_META_KEY,h==NF_NETDEV_INGRESS?NFT_META_IIF:NFT_META_OIF);
    u32(NFTA_META_DREG,NFT_REG32_15);
    done();
    begin("lookup");
    str(NFTA_LOOKUP_SET,h==NF_NETDEV_INGRESS?"permit_from_guest":"permit_to_guest");
    u32(NFTA_LOOKUP_SREG,NFT_REG_1);
    u32(NFTA_LOOKUP_FLAGS,0);
    done();
    begin("immediate");
    u32(NFTA_IMMEDIATE_DREG,NFT_REG_VERDICT);
    struct nlattr *d=nest(NFTA_IMMEDIATE_DATA);
    struct nlattr *v=nest(NFTA_DATA_VERDICT);
    u32(NFTA_VERDICT_CODE,NF_ACCEPT);
    end(v);
    end(d);
    done();
}
int main(void) {
    _Static_assert(NFT_MSG_NEWRULE==6 && NFT_MSG_GETRULE==7 && NFT_MSG_NEWSET==9 && NFT_MSG_GETSET==10,"object");
    _Static_assert(NFT_MSG_NEWSETELEM==12 && NFT_MSG_GETSETELEM==13 && NFT_MSG_DELSETELEM==14,"element");
    _Static_assert(NFTA_SET_TABLE==1 && NFTA_SET_NAME==2 && NFTA_SET_FLAGS==3 && NFTA_SET_KEY_TYPE==4 && NFTA_SET_KEY_LEN==5,"header");
    _Static_assert(NFTA_SET_DESC==9 && NFTA_SET_DESC_SIZE==1 && NFTA_SET_ID==10 && NFTA_SET_TIMEOUT==11 && NFTA_SET_PAD==14 && NFTA_SET_HANDLE==16,"metadata");
    _Static_assert(NFTA_SET_ELEM_LIST_TABLE==1 && NFTA_SET_ELEM_LIST_SET==2 && NFTA_SET_ELEM_LIST_ELEMENTS==3 && NFTA_SET_ELEM_KEY==1 && NFTA_SET_ELEM_EXPIRATION==5 && NFTA_SET_ELEM_PAD==8,"member");
    _Static_assert(NFTA_RULE_TABLE==1 && NFTA_RULE_CHAIN==2 && NFTA_RULE_HANDLE==3 && NFTA_RULE_EXPRESSIONS==4 && NFTA_RULE_PAD==8,"rule");
    _Static_assert(NFT_SET_TIMEOUT==16 && NFT_DATA_VALUE==0 && NFT_DATA_VALUE_MAXLEN==64,"key");
    nested=NLA_F_NESTED;
    rules(NF_NETDEV_INGRESS);
    rules(NF_NETDEV_EGRESS);
    nested=0;
    rules(NF_NETDEV_INGRESS);
    rules(NF_NETDEV_EGRESS);
    return fwrite(buf,1,at,stdout)==at ? 0 : 1;
}
