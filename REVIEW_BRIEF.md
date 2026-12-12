# Review brief for VSEC Research

Please review this summary as a critical reader for the research project led by Emil Husstege. Assess what can responsibly be stated in a first release and what test would most improve the evidence.

VSEC investigates whether an authorized operation can answer a query using a limited part of protected data. The research separates full-file decryption, bytes decrypted, plaintext resident during the operation and bytes returned. Semantically dead indexes are a design goal for limiting what routing data reveals. Positive Bloom proposes combining candidate filtering with exact lookup, scoped activation and source verification. Both index leakage and the integrated pipeline require further evaluation.

The team locally repeated the historical byte statistics on a container matched by SHA-256. The 333,521-byte region after its header measured 7.999515 bits of Shannon entropy per byte at the reported precision. Equal-length AES-GCM and compressed synthetic controls also gave high byte entropy, while the compressed sample differed on Pearson chi-square. These are descriptive format checks. Security and selective activation require direct tests. May DataLense benchmark figures are historical and are kept separate from new comparisons.

The proposed first package contains a research note, provenance, a threat model, reproduction instructions and synthetic measurement checks. A small local demonstrator would run equivalent queries through full-file decryption, indexed chunked authenticated encryption and the proposed VSEC path. Its measures include returned results, runtime exposure and observable index leakage. The experiment is pending. A synthetic telco workload, video seeking and a reviewed executable module can follow as separate experiments.

Please answer four questions.

1. Which statements are supported by the evidence described here, and which should be narrowed or framed as testable hypotheses?
2. What is the smallest fair experiment that could show reduced plaintext exposure while checking correctness and authorization?
3. What measurements would distinguish bytes read, bytes decrypted, peak readable data, returned data, and residual data after the operation?
4. Which review finding, if any, would prevent the first research note from being shared, and what specific evidence would resolve it?

Report the three most consequential findings, with a concrete next step for each.
