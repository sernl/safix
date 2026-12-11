//! Throwaway keys `ssh-keygen` wrote for the readers' tests, each with an
//! empty comment and, but for [`ENCRYPTED_ED25519`], no passphrase.

/// `rsa`, as `ssh-keygen` wrote it.
pub(crate) const RSA_PKCS1: &str = "\
-----BEGIN RSA PRIVATE KEY-----\n\
MIIEowIBAAKCAQEApqcZGzR1XmqL0lxMoh01F0U4TnzgAM3ucz+62y4go9q6t4eR\n\
7aYg9skcIbDivFyhc4x0+h0x3PABDAsr+QD8nonjxxTQBgdDehKQ3N85nhYjG/qp\n\
PcmfS7s5+eDMyRHg22wUBCzbHCCwfdQa54kXZod5cFT3t98MRPNoKUgi1MMIecYp\n\
eZglvLc0Q6t1cRFJRu81rjZ8GAl+QMbms9M7VhoUyMQVi8qU9ZQNjIoBl+nk618H\n\
fBH0oipLO6ij4z17cSLfaJeNrvItrSi0qs15brBnNveoQt+qmwmMDvaKE0+0MIcn\n\
oZk/JePG01eo/wykyq2l3OoD9FxNhmsmfcWDZwIDAQABAoIBABj55htbq1NxKG9o\n\
gduyAOjx6NRqhq/YLSp8nKaIrT+hYmZrHQW+5iXWUi8CcZjFUTUeEdICWhzAo4eI\n\
jRiOe03PYKHPjrW4lPZQngFcOyhkLPLeiErIUuVos/GtLUPdOBPqiL1vc48tnwXc\n\
qgOVWjp1h0+8jDu0ZARZbnzxYLb+HfYb0/yPHZ95vhJU4BF/Xb+iHK4SJyeOS1vs\n\
wD1sPjsnfV/DV6piYCkfVbTwPSLfBhfpThXgYkrd45Y3Acbt5CXwxC8hdCCce8qx\n\
F+fmqJ7oOoK2ibsHixOKKt7Nmhn5d6NDZEOXPG7qIwSrD6WOD8RaT1djvMwj++NB\n\
UiNobpECgYEA0Vq2+by49TjmzIiLM2Ni9gJ98jEESkmYrndnWbOEo5Duak1l2NVL\n\
XrBFADIH3QlPgciC2K92hbBqpL9G6ln5nBIMWJtKQoSXcpztfovfV6EAuEfbUtEW\n\
R9MiGYV4rSfUxx4TU4V6PcrQNNe3acgBz9H+Vw/ojGmHO+TH3gSbAf0CgYEAy8i9\n\
tUeA1VPs06I8gDt2xs8N2Pyt3LBt67iwgEcILVc9ettDxWY4CxHfKgRKT9isMJmS\n\
KUuGu/Tsd+7Wzd4jUREUsueizXvDIeGNxDIL4iqpBrFdK1YgLQ+ZgWucLYVExnp5\n\
DbzYKbLlpbfo560emyabgdeB57mEvTQ99lpX9jMCgYEAyH8ENXBUAiWYg9FQ3soU\n\
AF6ql8Pxw+Nv4cZgqDuQj8VBT3UIUP0UzX4q1uETPtCn4DdTeImyDJ7Dwzucgtvg\n\
fWObh1BRchrhn9ZCbKswHhAHTHUkys+LcwX05lQ5GjvHP1rCT37Jb1xIwhLFiP0P\n\
HySRXHfT0oVOCkI0V6A5g1ECgYByXALqOmg4T1K2KXNeWwB67TNOM+61zGTDRe/2\n\
7OXP3AdqbKYJnyWQQMVF5QZ27Jck5um5NuMzk20omOX+vcx/79/3zjn0qqGE3/kY\n\
wyUcFOiqEtrAOSLxZrG0iVkpyoIgCBbq+LEuJXDuoNiZOvPUCcR3ByOlkNzG+QxU\n\
tbprNQKBgHQZ6L+xwKHEpu+MRcbPS+vGM0jrMMgaRPAqg4Wxzmqdog3Cq6GBPlCI\n\
lo09euOpPolU6JQ62YnikpaCNIxTGoWO6/OZe/NfHl7MH3QOLg80QNVq4P7N9x1L\n\
F+9mSSDni7K+Ysdtfe/WGzAMi9Ljc4NQbu+WcF++H4NnGslrKS9D\n\
-----END RSA PRIVATE KEY-----\n\
";

/// `rsa.pub`, as `ssh-keygen` wrote it.
pub(crate) const RSA_PUB: &str = "\
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCmpxkbNHVeaovSXEyiHTUXRThOfOAAze5zP7rbLiCj2rq3h5HtpiD2yRwhsOK8XKFzjHT6HTHc8AEMCyv5APyeiePHFNAGB0N6EpDc3zmeFiMb+qk9yZ9Luzn54MzJEeDbbBQELNscILB91BrniRdmh3lwVPe33wxE82gpSCLUwwh5xil5mCW8tzRDq3VxEUlG7zWuNnwYCX5Axuaz0ztWGhTIxBWLypT1lA2MigGX6eTrXwd8EfSiKks7qKPjPXtxIt9ol42u8i2tKLSqzXlusGc296hC36qbCYwO9ooTT7QwhyehmT8l48bTV6j/DKTKraXc6gP0XE2GayZ9xYNn \n\
";

/// `ed`, as `ssh-keygen` wrote it.
pub(crate) const ED25519: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
QyNTUxOQAAACAbjPitDg2Y88Aj3zsnoV6MEZpK/F4ON7eo11pr5MUXpQAAAIgsMzWqLDM1\n\
qgAAAAtzc2gtZWQyNTUxOQAAACAbjPitDg2Y88Aj3zsnoV6MEZpK/F4ON7eo11pr5MUXpQ\n\
AAAEDa7vbL6u2gPf/C7M0Lt11TfcWRzr/nIrnMEqaHy3UmHRuM+K0ODZjzwCPfOyehXowR\n\
mkr8Xg43t6jXWmvkxRelAAAAAAECAwQF\n\
-----END OPENSSH PRIVATE KEY-----\n\
";

/// `ed.pub`, as `ssh-keygen` wrote it.
pub(crate) const ED25519_PUB: &str = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBuM+K0ODZjzwCPfOyehXowRmkr8Xg43t6jXWmvkxRel \n\
";

/// `ec`, as `ssh-keygen` wrote it.
pub(crate) const P256: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS\n\
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRfamep5XJD9YF8f8hoN2GzhoiUVQTy\n\
lCXmm/S7N3/fhUPpK9VBqGg4pkm6avBDUont66yRl5uE2LOmIal3fCtNAAAAoHlyTQN5ck\n\
0DAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF9qZ6nlckP1gXx/\n\
yGg3YbOGiJRVBPKUJeab9Ls3f9+FQ+kr1UGoaDimSbpq8ENSie3rrJGXm4TYs6YhqXd8K0\n\
0AAAAhAMaaQQ8rhpWy4E7IB9U2a48rZDjZ4VvmM2aN+leNkLVRAAAAAAECAwQFBgc=\n\
-----END OPENSSH PRIVATE KEY-----\n\
";

/// `ec.pub`, as `ssh-keygen` wrote it.
pub(crate) const P256_PUB: &str = "\
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF9qZ6nlckP1gXx/yGg3YbOGiJRVBPKUJeab9Ls3f9+FQ+kr1UGoaDimSbpq8ENSie3rrJGXm4TYs6YhqXd8K00= \n\
";

/// `enc`, as `ssh-keygen` wrote it.
pub(crate) const ENCRYPTED_ED25519: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAGewjGwl\n\
7vFjkUqct0Z78ZAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGhaTJQvC3slOBqS\n\
cw3bJQ/FSvWN4qdoRe9k1fcAe4aqAAAAkPF1yzqcpo6l35GTdheO+AHNHxY/UHNnkD5CmN\n\
ZEpB0t8P6p0AoIW/eFn6NQLSvnJpkUO5L0jv0yODqdL4vinluuDPhSBmRGijBNJQmNDjkD\n\
PzAw7jeGaZXDA7grgHPi8giSxJhDrZNau/J9KSofTszdb5pCICTlHFHGGHr1K0yhDH+YNn\n\
Tqb5eBZ4BoURThgg==\n\
-----END OPENSSH PRIVATE KEY-----\n\
";
