__attribute__((import_module("mesh.input.v1"),import_name("read")))
extern int mesh_input_read(unsigned offset,void *destination,unsigned length);
__attribute__((import_module("mesh.input.v1"),import_name("write")))
extern int mesh_input_write(unsigned offset,const void *source,unsigned length);
int turbo_main(void) {
  unsigned char buffer[4];
  if (mesh_input_read(0,buffer,4)!=4) return 1;
  return mesh_input_write(0,buffer,4);
}
