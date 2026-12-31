# JA4T rotation

This used to document JA4T (TCP fingerprint) rotation as an unsolved
research problem. It's since been implemented: see `tcpfp/ja4t_mangler.py`
and `docs/FINGERPRINTING.md`'s JA4T section for the mechanism, its safety
model, and what's verified vs. still a limitation (TCP option *order*
rotates; window size/MSS/window-scale *values* intentionally don't, for
protocol-correctness reasons explained there).
