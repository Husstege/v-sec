# Addendum, 11 December 2026: the full measurement package is archived

The manifest in this folder (registered in 13c1c95) says the private consumer-ui sources, the built assemblies and the private repeat set were left out. At the owner's request the hardware run's measurement package is now archived once, unchanged:

`results/runs/20261211T151047Z-5decdc20/received/Vault-factuur-hardware-A-20261211T151047Z-5decdc20-voor-Claude.zip`, SHA-256 `974f14d4e9d2a822e3f2de3fc504c3188110b0548792a3714ec5485a585694b1`, measurement commit `6744b16`.

That zip contains the private repeat set (SHA-256 `5a5ca42acb9dc26b45c85b2ea6fb7cb2d616a88678e24d624c9c87899f4369ce`) with the five consumer-ui sources used and `Vsec.Runtime.Core.dll`, and the built assemblies. They are not checked in separately; the full consumer-ui stays outside the repository. The manifest itself is left unchanged.
