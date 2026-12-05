# UK Cyber Defence Zeek sensor: cryptocurrency mining.
#
# Miners talk to their pool in JSON-RPC over plain TCP (the Stratum protocol
# and XMRig's variant of it). A match raises Signatures::Sensitive_Signature,
# which the Wazuh rules report (150067, and 150074 for these signatures).
# The pool's TLS variants are not visible; the intel lists cover known pools.

signature ukcd-mining-stratum {
	ip-proto == tcp
	tcp-state originator
	payload /.*\"method\" *: *\"mining\.(subscribe|authorize|submit|extranonce\.subscribe)\"/
	event "Cryptocurrency mining: Stratum pool sign-in"
}

signature ukcd-mining-xmrig {
	ip-proto == tcp
	tcp-state originator
	payload /.*\"method\" *: *\"login\".*\"agent\" *: *\"(XMRig|xmr-stak|XMRig-Proxy|cpuminer|SRBMiner|lolMiner)/
	event "Cryptocurrency mining: XMRig-style pool login"
}
