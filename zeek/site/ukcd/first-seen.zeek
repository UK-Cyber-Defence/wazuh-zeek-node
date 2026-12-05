##! First sightings on industrial networks, remembered across restarts.
##!
##! A plant network changes rarely: the same masters poll the same
##! controllers with the same functions for years. Something seen for the
##! first time is therefore worth a look, and is often the only sign of an
##! intruder using legitimate protocol functions. This script raises:
##!
##!   UKCD::New_OT_Device      a host in ``ot_nets`` (ZEEK_OT_NETS) sends or
##!                            answers traffic for the first time
##!   UKCD::New_ICS_Peer       two hosts talk over an industrial service
##!                            (``ics_ports``, or Modbus or DNP3 on any port)
##!                            for the first time
##!   UKCD::New_ICS_Operation  a host sends a device a write, control, state,
##!                            program or configuration operation
##!                            (``first_seen_categories`` in ics_wazuh.log) it
##!                            has not sent that device before
##!
##! What has been seen is kept in an SQLite database (``first_seen_db``),
##! so a restart, an upgrade or a reboot does not make everything new again.
##! For ``first_seen_learning`` (ZEEK_FIRST_SEEN_LEARN_DAYS) after the
##! database is created, sightings are recorded without notices, so the
##! sensor learns the plant's normal traffic before it reports changes.
##! Deleting the database starts learning again.
##!
##! Each sighting is looked up in the database once a day at most per Zeek
##! process; the database is written only when something is new. Cluster
##! workers share the database, and SQLite decides which of them saw a
##! thing first, so each is reported once.

@load base/frameworks/notice
@load base/frameworks/storage
@load policy/frameworks/storage/backend/sqlite
@load ./main
@load ./wazuh-logs
@load ./ics

module UKCD;

export {
	redef enum Notice::Type += {
		New_OT_Device,
		New_ICS_Peer,
		New_ICS_Operation,
	};

	## Track first sightings.
	const first_seen = T &redef;

	## Plant networks in which a new device is reported. Empty: devices are
	## not tracked (on office networks new devices are routine).
	const ot_nets: set[subnet] = {} &redef;

	## After the database is created, sightings are recorded silently for
	## this long. Zero reports from the start.
	const first_seen_learning = 7 days &redef;

	## The database. Its directory must exist and be writable by Zeek.
	const first_seen_db = "/var/lib/zeek-node/state/first-seen.sqlite" &redef;

	## ics_wazuh.log categories whose first use between two hosts is reported.
	const first_seen_categories: set[string] = {
		"write", "operate", "state_change", "program", "config",
	} &redef;
}

global fs_backend: opaque of Storage::BackendHandle;
global fs_ready = F;
global fs_learning_until: time = double_to_time(0.0);

# Keys already looked up by this process today.
global fs_cache: set[string] &create_expire=1 day;

function fs_open(): bool
	{
	local opts = Storage::BackendOptions(
		$sqlite=Storage::Backend::SQLite::Options($database_path=first_seen_db,
		                                          $table_name="ukcd_first_seen"));
	local res = Storage::Sync::open_backend(Storage::STORAGE_BACKEND_SQLITE, opts, string, time);

	if ( res$code != Storage::SUCCESS )
		{
		Reporter::warning(fmt("UKCD first-seen: cannot open %s (%s); first sightings are not reported",
		                      first_seen_db, res$error_str));
		return F;
		}

	fs_backend = res$value;
	return T;
	}

# The learning period runs from the first sighting ever recorded in the
# database, whichever process recorded it, so it survives restarts. It is
# set at the first sighting rather than at start-up so that it uses
# packet time, which is also right when Zeek reads a capture file.
function fs_learning_start(): bool
	{
	local now = network_time();
	local put = Storage::Sync::put(fs_backend, Storage::PutArgs($key="meta|created", $value=now, $overwrite=F));
	local created = now;

	if ( put$code == Storage::KEY_EXISTS )
		{
		local got = Storage::Sync::get(fs_backend, "meta|created");
		if ( got$code == Storage::SUCCESS )
			created = got$value as time;
		}
	else if ( put$code != Storage::SUCCESS )
		{
		Reporter::warning(fmt("UKCD first-seen: cannot write to %s (%s); first sightings are not reported",
		                      first_seen_db, put$error_str));
		fs_ready = F;
		return F;
		}

	fs_learning_until = created + first_seen_learning;
	return T;
	}

event zeek_init()
	{
	if ( ! first_seen )
		return;

	# Sightings happen on workers (or in a standalone Zeek).
	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::WORKER )
		return;

	fs_ready = fs_open();
	}

# Report ``n`` if ``key`` has never been seen, and remember it.
function fs_sighting(key: string, n: Notice::Info)
	{
	if ( ! fs_ready || key in fs_cache )
		return;

	if ( fs_learning_until == double_to_time(0.0) && ! fs_learning_start() )
		return;

	add fs_cache[key];

	local put = Storage::Sync::put(fs_backend,
	                               Storage::PutArgs($key=key, $value=network_time(), $overwrite=F));

	if ( put$code == Storage::KEY_EXISTS )
		return;

	if ( put$code != Storage::SUCCESS )
		{
		Reporter::warning(fmt("UKCD first-seen: cannot record %s (%s)", key, put$error_str));
		return;
		}

	# Each worker reads the packet clock of its own traffic, which can lag
	# a little behind the worker that created the database. With no
	# learning period there is nothing to compare.
	if ( first_seen_learning > 0 secs && network_time() < fs_learning_until )
		return;

	NOTICE(n);
	}

function in_ot_nets(a: addr): subnet
	{
	for ( n in ot_nets )
		if ( a in n )
			return n;

	return 0.0.0.0/32;
	}

function fs_device(c: connection, a: addr, peer: addr, l2: string)
	{
	local net = in_ot_nets(a);

	if ( net == 0.0.0.0/32 || a == 0.0.0.0 || is_v4_addr(a) && a in 224.0.0.0/3 )
		return;

	local mac = l2 == "" ? "" : fmt(" (MAC %s)", l2);
	local what = c?$service && |c$service| > 0 ? to_lower(join_string_set(c$service, ",")) : cat(c$id$resp_p);

	fs_sighting(cat("device|", a),
	            Notice::Info($note=New_OT_Device, $conn=c, $src=a,
	                         $msg=fmt("new device %s%s on plant network %s, first seen with %s (%s)",
	                                  a, mac, net, peer, what),
	                         $sub=l2, $identifier=cat(a)));
	}

event connection_state_remove(c: connection) &priority=-3
	{
	if ( ! fs_ready )
		return;

	local id = c$id;
	local answered = c$resp$num_pkts > 0;

	if ( |ot_nets| > 0 )
		{
		fs_device(c, id$orig_h, id$resp_h, c$orig?$l2_addr ? c$orig$l2_addr : "");
		if ( answered )
			fs_device(c, id$resp_h, id$orig_h, c$resp?$l2_addr ? c$resp$l2_addr : "");
		}

	if ( ! answered )
		return;

	local svc = c?$service ? to_lower(join_string_set(c$service, ",")) : "";

	if ( id$resp_p !in ics_ports && /(^|,)(modbus|dnp3)/ !in to_lower(svc) )
		return;

	local label = svc == "" ? cat(id$resp_p) : fmt("%s on %s", svc, id$resp_p);

	fs_sighting(fmt("peer|%s|%s|%s", id$resp_p, id$orig_h, id$resp_h),
	            Notice::Info($note=New_ICS_Peer, $conn=c,
	                         $msg=fmt("%s used %s with %s for the first time", id$orig_h, label, id$resp_h),
	                         $sub=label, $identifier=cat(id$orig_h, id$resp_h, id$resp_p)));
	}

event UKCD::log_ics(rec: ICSInfo)
	{
	if ( ! fs_ready || rec$ics_category !in first_seen_categories )
		return;

	fs_sighting(fmt("op|%s|%s|%s|%s", rec$ics_protocol, rec$ics_src, rec$ics_dst, rec$ics_operation),
	            Notice::Info($note=New_ICS_Operation, $src=rec$ics_src, $dst=rec$ics_dst,
	                         $uid=rec$uid, $id=rec$id,
	                         $msg=fmt("%s sent %s %s (%s) to %s for the first time",
	                                  rec$ics_src, rec$ics_protocol, rec$ics_operation,
	                                  rec$ics_category, rec$ics_dst),
	                         $sub=rec$ics_category,
	                         $identifier=cat(rec$ics_protocol, rec$ics_src, rec$ics_dst, rec$ics_operation)));
	}
