__attribute__((import_module("mesh.input.v1"),import_name("read")))
extern int mesh_input_read(unsigned offset,void *destination,unsigned length);
int turbo_main(void) {
  /* Caller owns exactly four input bytes. Valid source, invalid destination. */
  return mesh_input_read(0,(void *)0xfffffffcu,4);
}
