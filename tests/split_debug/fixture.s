.text
.globl _start
.type _start,@function
_start:
    ret
.size _start,.-_start

.p2align 4
.type companion_only,@function
companion_only:
    add %rbx,%rax
    ret
.size companion_only,.-companion_only
