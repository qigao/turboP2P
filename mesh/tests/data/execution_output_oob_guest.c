__attribute__((import_module("mesh.output.v1"),import_name("write")))
extern int mesh_output_write(const void *source,unsigned length);
int turbo_main(void) {
  const unsigned char bytes[]={0x56,0x78};
  if (mesh_output_write(bytes,2)!=2) return 1;
  return mesh_output_write((const void *)0xfffffffcu,4);
}
