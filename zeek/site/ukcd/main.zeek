##! Shared settings for the UK Cyber Defence Zeek sensor.

module UKCD;

export {
	## Name of this sensor. It is added to every log record as ``_sensor``.
	const sensor_name = gethostname() &redef;

	## Client short code (for example ``BAKTIL``). When set it is added to
	## every log record as ``_client``.
	const client = "" &redef;

	## Returns true for an address on the internet: neither one of the
	## monitored networks (Site::local_nets) nor private, loopback,
	## link-local, multicast or broadcast space.
	global is_external: function(a: addr): bool;
}

const non_internet_space: set[subnet] = {
	0.0.0.0/8,
	224.0.0.0/3,
	100.64.0.0/10,
	[ff00::]/8,
};

function is_external(a: addr): bool
	{
	if ( Site::is_local_addr(a) || Site::is_private_addr(a) )
		return F;

	if ( a in non_internet_space || a == 255.255.255.255 )
		return F;

	return T;
	}
