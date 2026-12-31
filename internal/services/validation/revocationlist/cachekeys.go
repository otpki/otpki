package revocationlist

const (
	PrefixCRLByID       = "crl:id"        // crl:id:{id}
	PrefixCRLByCDP      = "crl:cdp"       // crl:cdp:{querystring}
	PrefixDeltaCRLByCDP = "crl:delta:cdp" // crl:delta:cdp:{querystring}
)

func GetCdpPrefix(isDelta bool) string {
	if isDelta {
		return PrefixDeltaCRLByCDP
	}
	return PrefixCRLByCDP
}
