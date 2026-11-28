__attribute__((import_module("mesh.output.v1"),import_name("write")))
extern int mesh_output_write(const void *source,unsigned length);
int turbo_main(void) {
  const unsigned char bytes[]={0x56,0x78,0x12,0x34};
  return mesh_output_write(bytes,4)==4 ? 0 : 1;
}
