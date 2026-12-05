##! Port and address scan detection.
##!
##! Zeek no longer ships scan detection. This script counts failed connection
##! attempts (SYNs that were refused or never answered) per source over an
##! interval and raises:
##!
##!   UKCD::Port_Scan     one source tried many ports on one host
##!   UKCD::Address_Scan  one source tried one port on many hosts
##!
##! Both notices are suppressed for an hour per source and target.

@load base/frameworks/notice
@load base/frameworks/sumstats

module UKCD;

export {
	redef enum Notice::Type += {
		Port_Scan,
		Address_Scan,
	};

	## Interval over which failed attempts are counted.
	const scan_interval = 5 min &redef;

	## Distinct ports on one host that make a port scan.
	const port_scan_threshold = 15.0 &redef;

	## Distinct hosts on one port that make an address scan.
	const address_scan_threshold = 25.0 &redef;

	## Sources never reported, such as authorised vulnerability scanners.
	const scan_ignore: set[subnet] = {} &redef;
}

event zeek_init()
	{
	local rp = SumStats::Reducer($stream="ukcd.scan.port", $apply=set(SumStats::UNIQUE));
	SumStats::create([$name="ukcd-port-scan",
	                  $epoch=scan_interval,
	                  $reducers=set(rp),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	return result["ukcd.scan.port"]$unique + 0.0;
	                  	},
	                  $threshold=port_scan_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	local n = result["ukcd.scan.port"]$unique;
	                  	NOTICE([$note=Port_Scan,
	                  	        $src=key$host,
	                  	        $dst=to_addr(key$str),
	                  	        $msg=fmt("%s tried %d ports on %s within %s", key$host, n, key$str, scan_interval),
	                  	        $sub=fmt("%d ports", n),
	                  	        $identifier=cat(key$host, key$str)]);
	                  	}]);

	local ra = SumStats::Reducer($stream="ukcd.scan.addr", $apply=set(SumStats::UNIQUE));
	SumStats::create([$name="ukcd-address-scan",
	                  $epoch=scan_interval,
	                  $reducers=set(ra),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	return result["ukcd.scan.addr"]$unique + 0.0;
	                  	},
	                  $threshold=address_scan_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	local n = result["ukcd.scan.addr"]$unique;
	                  	NOTICE([$note=Address_Scan,
	                  	        $src=key$host,
	                  	        $p=to_port(key$str),
	                  	        $msg=fmt("%s tried port %s on %d hosts within %s", key$host, key$str, n, scan_interval),
	                  	        $sub=fmt("%d hosts", n),
	                  	        $identifier=cat(key$host, key$str)]);
	                  	}]);
	}

function add_scan_attempt(id: conn_id)
	{
	if ( id$orig_h in scan_ignore )
		return;

	SumStats::observe("ukcd.scan.port",
	                  SumStats::Key($host=id$orig_h, $str=cat(id$resp_h)),
	                  SumStats::Observation($str=cat(id$resp_p)));
	SumStats::observe("ukcd.scan.addr",
	                  SumStats::Key($host=id$orig_h, $str=cat(id$resp_p)),
	                  SumStats::Observation($str=cat(id$resp_h)));
	}

# A SYN that was never answered.
event connection_attempt(c: connection)
	{
	add_scan_attempt(c$id);
	}

# A SYN answered with a reset.
event connection_rejected(c: connection)
	{
	add_scan_attempt(c$id);
	}
