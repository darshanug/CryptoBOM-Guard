# OCI audit re-run (1 Jan 2027)
Scanner: binary-scanner from origin/integration/final-release (9b55a5c), built outside the working tree.
Command: binary-signature-engine --input weak_image_oci.tar --signatures signatures.json --output oci-findings.json
Result: expected 7, found 7, matched 7 (signature, file, offset).
The binary scanner on the Member 3 branches is older and has no OCI handling.
