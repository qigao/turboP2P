#define _GNU_SOURCE
#include "mesh_mgmt_execution_linux_sandbox.h"
#include <errno.h>
#include <stddef.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__) && !defined(__ILP32__)
#define WORKER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define WORKER_ARCH AUDIT_ARCH_AARCH64
#else
#error "The restricted Linux worker requires x86-64 or AArch64"
#endif

int mesh_mgmt_execution_linux_close_inherited_v1(void) {
  if (syscall(SYS_close_range,3u,UINT_MAX,0u)!=0) return -1;
  return prctl(PR_SET_DUMPABLE,0,0,0,0);
}

static int limit_resource(int resource,rlim_t value) {
  const struct rlimit limit={value,value};
  return setrlimit(resource,&limit);
}
int mesh_mgmt_execution_linux_limit_v1(uint64_t address_space_bytes,uint64_t timeout_ms) {
  if (address_space_bytes<UINT64_C(67108864) ||
      address_space_bytes>UINT64_C(2147483648) || !timeout_ms ||
      timeout_ms>UINT64_C(3600000))
    return -1;
  const rlim_t seconds=(rlim_t)((timeout_ms+999u)/1000u+1u);
  if (limit_resource(RLIMIT_CORE,0)!=0 ||
      limit_resource(RLIMIT_FSIZE,0)!=0 ||
      limit_resource(RLIMIT_AS,(rlim_t)address_space_bytes)!=0 ||
      limit_resource(RLIMIT_CPU,seconds)!=0)
    return -1;
  return 0;
}

#define ALLOW_SYSCALL(n) \
  BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1), \
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
#define ARG_LOW(i) ((unsigned int)offsetof(struct seccomp_data,args[(i)]))
#define DENY (SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))
/* For these two little-endian 64-bit Linux targets the low argument word
 * contains fd and PROT_* flags. The kernel rejects unknown high bits.
 * Default-deny also rejects x32 ABI syscall numbers. */
int mesh_mgmt_execution_linux_sandbox_enter_v1(void *context) {
  (void)context;
  static const struct sock_filter filter[]={
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,WORKER_ARCH,1,0),
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
    /* Only stdout/stderr writes: no newly opened or inherited external fd. */
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_write,0,5),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,ARG_LOW(0)),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,STDOUT_FILENO,2,0),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,STDERR_FILENO,1,0),
    BPF_STMT(BPF_RET|BPF_K,DENY),
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    /* Non-executable mappings only. No JIT or executable guest buffers. */
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mmap,1,0),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mprotect,0,4),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,ARG_LOW(2)),
    BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,PROT_EXEC,0,1),
    BPF_STMT(BPF_RET|BPF_K,DENY),
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    ALLOW_SYSCALL(SYS_brk),
    ALLOW_SYSCALL(SYS_munmap),
    ALLOW_SYSCALL(SYS_mremap),
    ALLOW_SYSCALL(SYS_madvise),
    ALLOW_SYSCALL(SYS_futex),
    ALLOW_SYSCALL(SYS_clock_gettime),
    ALLOW_SYSCALL(SYS_gettimeofday),
    ALLOW_SYSCALL(SYS_rt_sigaction),
    ALLOW_SYSCALL(SYS_rt_sigprocmask),
    ALLOW_SYSCALL(SYS_rt_sigreturn),
    ALLOW_SYSCALL(SYS_sigaltstack),
    ALLOW_SYSCALL(SYS_getpid),
    ALLOW_SYSCALL(SYS_gettid),
    ALLOW_SYSCALL(SYS_sched_yield),
    ALLOW_SYSCALL(SYS_getrandom),
    ALLOW_SYSCALL(SYS_close),
    ALLOW_SYSCALL(SYS_exit),
    ALLOW_SYSCALL(SYS_exit_group),
    BPF_STMT(BPF_RET|BPF_K,DENY)
  };
  const struct sock_fprog program={
      .len=(unsigned short)(sizeof(filter)/sizeof(filter[0])),
      .filter=(struct sock_filter *)filter};
  /* No stdin access or extra descriptors after this point; the complete
   * request and exact verified module are already in private memory. */
  if (close(STDIN_FILENO)!=0 ||
      syscall(SYS_close_range,3u,UINT_MAX,0u)!=0 ||
      limit_resource(RLIMIT_NOFILE,3)!=0 ||
      prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0)
    return -1;
  return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program,0,0);
}
