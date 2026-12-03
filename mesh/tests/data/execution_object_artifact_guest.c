__attribute__((import_module("mesh.object.v1"),import_name("size")))
extern int mesh_object_size(void);
__attribute__((import_module("mesh.object.v1"),import_name("read")))
extern int mesh_object_read(unsigned offset,void *destination,unsigned length);
__attribute__((import_module("mesh.output.v1"),import_name("write")))
extern int mesh_output_write(const void *source,unsigned length);
int turbo_main(void) {
  unsigned char bytes[4]={0};
  unsigned char chunk[4096];
  if (mesh_object_size()!=131072) return 1;
  if (mesh_object_read(65534,bytes,4)!=4) return 2;
  if (bytes[0]!=0x12 || bytes[1]!=0x34 || bytes[2]!=0x56 || bytes[3]!=0x78)
    return 3;
  for (unsigned i=0;i<sizeof(chunk);++i) chunk[i]=bytes[(i+2u)%4u];
  if (mesh_output_write(chunk,sizeof(chunk))!=(int)sizeof(chunk)) return 4;
  for (unsigned i=0;i<sizeof(chunk);++i) chunk[i]^=0xa5u;
  if (mesh_output_write(chunk,sizeof(chunk))!=(int)sizeof(chunk)) return 5;
  chunk[0]=0xe1u;
  if (mesh_output_write(chunk,1u)!=1) return 6;
  return 0;
}
