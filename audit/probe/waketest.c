#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
static unsigned int w1, w2;
static long fut(unsigned int *u,int op,unsigned v){return syscall(SYS_futex,u,op,v,NULL,NULL,0);} 
int main(void){
  errno=0; long a=fut(&w1,FUTEX_WAKE,1); printf("WAKE(shared) ret=%ld errno=%d\n",a,errno);
  errno=0; long b=fut(&w2,FUTEX_WAKE|FUTEX_PRIVATE_FLAG,1); printf("WAKE(private) ret=%ld errno=%d\n",b,errno);
  errno=0; long c=fut(&w1,FUTEX_WAKE|FUTEX_PRIVATE_FLAG,1); printf("WAKE(private,shared-word) ret=%ld errno=%d\n",c,errno);
  return 0;
}
