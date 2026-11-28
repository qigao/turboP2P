#include <stdio.h>
#include <signal.h>
#include <unistd.h>
#include <sys/resource.h>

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
  raise(SIGSEGV);
  return 12;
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
