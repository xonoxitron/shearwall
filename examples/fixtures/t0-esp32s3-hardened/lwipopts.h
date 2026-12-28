/* Hardened lwIP configuration for 512 KiB SRAM ESP32-S3 Wi-Fi Web Server */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

/* Hardware TRNG-backed RFC 6528 TCP Initial Sequence Number hook */
#define LWIP_HOOK_TCP_ISN(local_ip, local_port, remote_ip, remote_port) \
    shearwall_trng_tcp_isn(local_ip, local_port, remote_ip, remote_port)

/* Drop fragmented IP packets to block teardrop / memory exhaustion */
#define IP_REASSEMBLY           0
#define IP_FRAG                 0

/* Bounded TCP PCB & SYN backlog pools tuned for 512 KiB SRAM */
#define MEMP_NUM_TCP_PCB        8
#define TCP_LISTEN_BACKLOG      1
#define TCP_DEFAULT_LISTEN_BACKLOG 4
#define MEMP_NUM_TCP_SEG        16
#define LWIP_RANDOMIZE_INITIAL_LOCAL_PORTS 1

#endif /* LWIPOPTS_H */
