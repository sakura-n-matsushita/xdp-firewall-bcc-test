# xdp-firewall-bcc

Small XDP firewall examples using BCC.

Included scripts:

- `xdp_fw.py`: basic XDP firewall with `BPF_ARRAY` stats
- `xdp_fw_percpu.py`: per-CPU stats variant using `BPF_PERCPU_ARRAY`

## Requirements

Tested for Ubuntu 22.04 style environments with BCC installed:

```bash
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

## Examples

Basic version:

```bash
sudo python3 xdp_fw.py start eth0
sudo python3 xdp_fw.py add -p icmp -j DROP
sudo python3 xdp_fw.py list
sudo python3 xdp_fw.py stats
sudo python3 xdp_fw.py stop
```

Per-CPU version:

```bash
sudo python3 xdp_fw_percpu.py start eth0
sudo python3 xdp_fw_percpu.py add -p icmp -j DROP
sudo python3 xdp_fw_percpu.py stats
sudo python3 xdp_fw_percpu.py stop
```
