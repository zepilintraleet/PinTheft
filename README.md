# PinTheft — CVE-2026-43494

- Proof of concept for a local privilege escalation (linux) .
- tested on a virtual machine with kernel: 6.12.88+deb13-amd64

## Files

- `src/poc.c` — PoC - C
- `src/poc.py` — PoC - Python3
- `src/shellcode.asm` — ELF x86_64 payload, 131 bytes (`setuid(0)` + `execve("/bin/sh")`)

## Use

```
gcc -O2 -o poc poc.c && ./poc 
python3 poc.py 
```


## Sources

- https://cveawg.mitre.org/api/cve/CVE-2026-43494
- https://lore.kernel.org/netdev/20260505234336.2132721-1-achender@kernel.org/
- https://github.com/v12-security/pocs/tree/main/pintheft

-----------------------------------------------------------------------------------
