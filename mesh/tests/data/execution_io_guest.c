/* Deliberately split output into two ordered writes. */
__attribute__((import_module("mesh.input.v1"),import_name("size")))
extern int mesh_input_size(void);
__attribute__((import_module("mesh.input.v1"),import_name("read")))
extern int mesh_input_read(unsigned offset,void *destination,unsigned length);
__attribute__((import_module("mesh.output.v1"),import_name("write")))
extern int mesh_output_write(const void *source,unsigned length);
int turbo_main(void) {
  unsigned char bytes[4]={0};
  if (mesh_input_size()!=4) return 1;
  if (mesh_input_read(0,bytes,4)!=4) return 2;
  if (mesh_output_write(bytes+2,2)!=2) return 3;
  if (mesh_output_write(bytes,2)!=2) return 4;
  return bytes[0]==0x12 && bytes[1]==0x34 && bytes[2]==0x56 && bytes[3]==0x78
      ? 0 : 5;
}
