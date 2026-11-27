ENTRY(_start)
PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS
{
  . = 0x0000008000400000;
  .text : ALIGN(0x1000)
  {
    *(.text.start)
    *(.text .text.*)
    *(.rodata .rodata.*)
  } :text
  . = ALIGN(0x1000);
  .data :
  {
    *(.tdata .tdata.*)
    *(.tbss .tbss.*)
    *(.data.rel.ro .data.rel.ro.*)
    *(.got .got.*)
    *(.data .data.*)
    *(.bss .bss.* COMMON)
  } :data
  /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) *(.gnu*) }
}
