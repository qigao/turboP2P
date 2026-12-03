#include <stdio.h>
#include <signal.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/prctl.h>

/* Trusted fault-injection executables only; not deployable worker profiles.
 * Wait for EOF so the parent tests its real Process deadline/output/exit
 * boundary rather than failing its initial stdin write. */
int main(void) {
  const struct rlimit no_core={0,0};
  if (setrlimit(RLIMIT_CORE,&no_core)!=0) return 10;
  while (fgetc(stdin)!=EOF) {}
  if (ferror(stdin)) return 11;
#if MESH_PROCESS_FAULT_MODE == 1
  for (;;) pause();
#elif MESH_PROCESS_FAULT_MODE == 2
  /* RLIMIT_CORE alone does not suppress a piped kernel.core_pattern.
   * This fixture tests signal termination, not the host's crash collector.
   * Make this test child non-dumpable before delivering the real signal. */
  if (prctl(PR_SET_DUMPABLE,0L,0L,0L,0L)!=0) return 12;
  raise(SIGSEGV);
  return 14;
#elif MESH_PROCESS_FAULT_MODE == 3
  char bytes[4096]={0};
  for (unsigned i=0;i<256u;++i)
    if (write(STDOUT_FILENO,bytes,sizeof(bytes))!=(ssize_t)sizeof(bytes))
      return 13;
  return 0;
#else
#error "Unknown fault test"
#endif
}
