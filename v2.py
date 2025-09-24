#!/usr/bin/env python3
# test_hello_pwntools.py
from pwn import *
import time

HOST = '34.252.33.37'
PORT = 31837

context.update(arch='amd64', os='linux')
context.log_level = 'info'

# shellcode: push "PING\n", set rsi->rsp, write(1,rsp,5)
sc = asm("""
    xor rax,rax
    push 0x0a474e49    /* "ING\n" reversed then we'll push 'P' */
    push 0x50
    mov rsi, rsp
    mov rdx, 5
    mov rax, 1
    mov rdi, 1
    syscall
""")

# send variations helper
def send_variations(sc):
    tries = [
        ("raw", lambda p: p.send(sc)),
        ("len_line_then_raw", lambda p: (p.sendline(str(len(sc))), p.send(sc))),
        ("base64_line_then_raw", lambda p: (p.sendline(sc.encode('base64') if False else ''), None))
    ]
    # note: the base64 line is placeholder; we'll implement only raw and length-prefix
    for name, sender in tries[:2]:
        try:
            p = remote(HOST, PORT, timeout=6)
        except Exception as e:
            print("connect error:", e)
            return
        try:
            try:
                prompt = p.recvuntil(b"Send your shellcode:", timeout=2)
                print("prompt:", prompt)
            except Exception:
                pass
            print("Trying send mode:", name)
            sender(p)
            out = p.recvall(timeout=4)
            print("=== OUTPUT (len=%d) ===" % len(out))
            print(out)
        except Exception as e:
            print("error during try:", e)
        finally:
            try:
                p.close()
            except:
                pass
        time.sleep(0.5)

if __name__ == '__main__':
    print("Shellcode len:", len(sc))
    send_variations(sc)
