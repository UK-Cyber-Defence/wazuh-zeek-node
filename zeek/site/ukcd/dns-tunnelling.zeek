##! DNS tunnelling detection.
##!
##! Tunnelling tools (iodine, dnscat2, DNS-based command and control) encode
##! data in the names they look up, so one client queries a large number of
##! distinct names below a single domain. This script counts distinct names
##! per client and registered domain over an interval and raises
##! UKCD::DNS_Tunnelling when the count passes the threshold. The notice is
##! suppressed for an hour per client and domain.
##!
##! Reverse lookups, the site's own zones (Site::local_zones) and services
##! that legitimately use DNS as a lookup protocol (anti-virus reputation,
##! block lists, CDNs) are ignored; extend ``dns_tunnel_ignore`` for others.

@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/protocols/dns

module UKCD;

export {
	redef enum Notice::Type += {
		DNS_Tunnelling,
	};

	## Interval over which distinct names are counted.
	const dns_tunnel_interval = 5 min &redef;

	## Distinct names below one domain from one client that raise the notice.
	const dns_tunnel_threshold = 150.0 &redef;

	## Registered domains never reported.
	const dns_tunnel_ignore: set[string] = {
		"in-addr.arpa", "ip6.arpa",
		"sophosxl.net", "e5.sk", "mcafee.com", "trendmicro.com", "webroot.com",
		"bitdefender.net", "kaspersky.com", "avast.com", "avg.com", "eset.com",
		"spamhaus.org", "spamcop.net", "sorbs.net", "barracudacentral.org",
		"uribl.com", "surbl.org", "mailspike.net", "senderscore.com",
		"akamaiedge.net", "akamai.net", "cloudfront.net", "amazonaws.com",
		"msedge.net", "trafficmanager.net", "azurefd.net", "1e100.net",
	} &redef;

	## Second-level labels treated as part of a public suffix under a
	## two-letter country code (for example co.uk, com.au).
	const public_second_levels: set[string] = {
		"ac", "co", "com", "edu", "gov", "ltd", "me", "mod", "net", "nhs",
		"org", "plc", "police", "sch",
	} &redef;
}

function registered_domain(name: string): string
	{
	local labels = split_string(to_lower(name), /\./);
	local n = |labels|;

	if ( n <= 2 )
		return to_lower(name);

	if ( |labels[n - 1]| == 2 && labels[n - 2] in public_second_levels )
		return cat(labels[n - 3], ".", labels[n - 2], ".", labels[n - 1]);

	return cat(labels[n - 2], ".", labels[n - 1]);
	}

event zeek_init()
	{
	local r = SumStats::Reducer($stream="ukcd.dns.names", $apply=set(SumStats::UNIQUE));
	SumStats::create([$name="ukcd-dns-tunnelling",
	                  $epoch=dns_tunnel_interval,
	                  $reducers=set(r),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	return result["ukcd.dns.names"]$unique + 0.0;
	                  	},
	                  $threshold=dns_tunnel_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	local n = result["ukcd.dns.names"]$unique;
	                  	NOTICE([$note=DNS_Tunnelling,
	                  	        $src=key$host,
	                  	        $msg=fmt("%s looked up %d distinct names below %s within %s",
	                  	                 key$host, n, key$str, dns_tunnel_interval),
	                  	        $sub=key$str,
	                  	        $identifier=cat(key$host, key$str)]);
	                  	}]);
	}

event DNS::log_dns(rec: DNS::Info)
	{
	if ( ! rec?$query || rec$query == "" )
		return;

	if ( Site::is_local_name(rec$query) )
		return;

	local domain = registered_domain(rec$query);

	if ( domain in dns_tunnel_ignore )
		return;

	SumStats::observe("ukcd.dns.names",
	                  SumStats::Key($host=rec$id$orig_h, $str=domain),
	                  SumStats::Observation($str=to_lower(rec$query)));
	}
