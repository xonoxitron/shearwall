cmake_minimum_required(VERSION 3.28)
project(hardened_target C)
add_compile_options(
  -fstack-protector-strong
  -D_FORTIFY_SOURCE=3
  -ftrivial-auto-var-init=zero
  -fcf-protection=full
  -fPIE
)
add_link_options(-pie -Wl,-z,relro,-z,now)
