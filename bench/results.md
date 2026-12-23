# croll vs gvisor netstack

median of 5 runs, 2 s each. higher is better for mbit/s and conn/s, lower for the rest

| | croll | gvisor | croll, offload | gvisor, offload |
|---|---|---|---|---|
| receive, 1 connection, mbit/s | 3599 | 1600 | 17176 | 13455 |
| receive, 8 connections, mbit/s | 3768 | 1596 | 20365 | 11827 |
| send, 1 connection, mbit/s | 1451 | 1583 | 13924 | 13533 |
| send, 8 connections, mbit/s | 1850 | 1773 | 18714 | 17848 |
| cpu, receive on 1 connection, s/GB | 4.9 | 11.7 | 0.8 | 1.3 |
| cpu, send on 1 connection, s/GB | 9.0 | 14.7 | 1.1 | 1.8 |
| 64 byte round trip, p50, µs | 45 | 77 | 50 | 80 |
| connect, request, close, conn/s | 23913 | 15575 | 25185 | 14507 |
| idle connection, KiB | 16 | 15 | 17 | 15 |
| idle connection after 4 MiB each way, KiB | 11 | 31 | 12 | 31 |

with 20 ms of delay and 1% loss, mbit/s, 1 connection, median of 9 runs of 8 s and the range

| | croll | gvisor | croll, offload | gvisor, offload |
|---|---|---|---|---|
| receive | 11 (7–29) | 10 (7–29) | 26 (10–54) | 9 (8–14) |
| send | 5 (4–6) | 7 (5–9) | 50 (40–61) | 20 (10–60) |

the kernel is the peer, over a tun device with mtu 1500. buffers 1 MiB, gvisor `v0.0.0-20261213122542-94651f209229` with crossloom's settings. xeon e5-2670 v3, 12 vcpus in kvm, linux 7.3.9, go 1.27.5

the first table is `go tool mage bench`
