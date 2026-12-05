##! Threat intelligence matching.
##!
##! zeek-node-intel-sync converts the UK Cyber Defence indicator lists (the
##! Hive and malicious-ioc CDB lists in the public Wazuh ruleset) into Zeek
##! intel files under /var/lib/zeek-node/intel. Zeek re-reads a file when it
##! changes, and an indicator expires if no sync has refreshed it for
##! ``Intel::item_expiration``, so indicators removed from the lists drop out.
##!
##! Every sighting would otherwise be logged, so a busy attacker address would
##! write one intel.log line per connection. Repeated sightings of the same
##! indicator between the same hosts in the same place are logged once per
##! ``intel_dedup_interval``.

@load base/frameworks/intel
@load policy/frameworks/intel/seen
@load policy/frameworks/intel/do_expire

module UKCD;

export {
	## Log a repeated sighting at most once in this interval.
	const intel_dedup_interval = 1 hr &redef;
}

# Indicators are refreshed by the daily sync.
redef Intel::item_expiration = 3 days;

global intel_logged: set[string] &create_expire=intel_dedup_interval;

hook Intel::extend_match(info: Intel::Info, s: Intel::Seen, items: set[Intel::Item]) &priority=-5
	{
	local hosts = "";

	if ( info?$id )
		hosts = cat(info$id$orig_h, ">", info$id$resp_h);
	else if ( s?$host )
		hosts = cat(s$host);

	local key = cat(s$indicator, "|", s$where, "|", hosts);

	if ( key in intel_logged )
		break;

	add intel_logged[key];
	}
