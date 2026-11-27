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
    *(.ltext .ltext.*)
    *(.rodata .rodata.*)
    *(.lrodata .lrodata.*)
  } :text

  . = ALIGN(0x1000);
  .data :
  {
    *(.data .data.*)
    *(.ldata .ldata.*)
    *(.bss .bss.* COMMON)
    *(.lbss .lbss.*)
  } :data

  /DISCARD/ :
  {
    *(.comment)
    *(.eh_frame*)
    *(.note*)
  }
}
