cmake_minimum_required(VERSION 3.16)
project(esp32s3_hardened_web)

add_compile_options(
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=3
    -ftrivial-auto-var-init=zero
    -fPIE
)
add_link_options(-pie -Wl,-z,relro,-z,now)
