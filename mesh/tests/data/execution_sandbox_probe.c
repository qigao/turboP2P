#define _GNU_SOURCE
#include "mesh_mgmt_execution_linux_sandbox.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

/* Real kernel policy probe, only a test executable. All operations are
 * harmless probes of the same production guard used by the trusted worker. */
int main(int argc,char **argv) {
  if (argc!=2) return 1;
  int inherited=atoi(argv[1]);
  if (inherited<3 || fcntl(inherited,F_GETFD)<0) return 2;
  if (mesh_mgmt_execution_linux_close_inherited_v1()!=0) return 3;
  errno=0;
  if (fcntl(inherited,F_GETFD)!=-1 || errno!=EBADF) return 4;
  if (getenv("MESH_TEST_PARENT_SECRET")!=NULL) return 5;
  const uint64_t budget=UINT64_C(134217728);
  if (mesh_mgmt_execution_linux_limit_v1(budget,1000u)!=0) return 6;
  struct rlimit as={0},cpu={0},core={0};
  if (getrlimit(RLIMIT_AS,&as)!=0 || as.rlim_cur!=budget ||
      getrlimit(RLIMIT_CPU,&cpu)!=0 || cpu.rlim_cur!=2u ||
      getrlimit(RLIMIT_CORE,&core)!=0 || core.rlim_cur!=0u) return 7;
  if (mesh_mgmt_execution_linux_sandbox_enter_v1(NULL)!=0) return 8;
  errno=0;
  if (open("/dev/null",O_RDONLY)!=-1 || errno!=EPERM) return 9;
  errno=0;
  if (socket(AF_INET,SOCK_STREAM,0)!=-1 || errno!=EPERM) return 10;
  errno=0;
  pid_t child=fork();
  if (child==0) _exit(11);
  if (child!=-1 || errno!=EPERM) return 11;
  errno=0;
  if (mmap(NULL,4096u,PROT_READ|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)!=MAP_FAILED ||
      errno!=EPERM) return 12;
  void *p=mmap(NULL,4096u,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if (p==MAP_FAILED) return 13;
  errno=0;
  if (mprotect(p,4096u,PROT_READ|PROT_EXEC)!=-1 || errno!=EPERM) return 14;
  if (munmap(p,4096u)!=0) return 15;
  errno=0;
  if (mmap(NULL,(size_t)budget*2u,PROT_READ|PROT_WRITE,
      MAP_PRIVATE|MAP_ANONYMOUS,-1,0)!=MAP_FAILED || errno!=ENOMEM) return 16;
  errno=0;
  if (write(inherited,"x",1u)!=-1 || errno!=EPERM) return 17;
  return 0;
}
