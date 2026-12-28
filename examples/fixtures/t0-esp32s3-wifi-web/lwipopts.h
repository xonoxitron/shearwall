/* Unhardened default lwIP configuration for ESP32-S3 Wi-Fi Web Server */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

/* Predictable TCP ISN: LWIP_HOOK_TCP_ISN omitted */
#define IP_REASSEMBLY           1
#define IP_FRAG                 1
#define MEMP_NUM_TCP_PCB        64
#define TCP_LISTEN_BACKLOG      0
#define MEMP_NUM_TCP_SEG        64

#endif /* LWIPOPTS_H */
