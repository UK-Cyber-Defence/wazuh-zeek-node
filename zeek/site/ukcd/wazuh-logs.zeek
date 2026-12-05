##! Filtered copies of conn.log and files.log for the Wazuh agent.
##!
##! A busy network produces far more connection and file records than a
##! Wazuh manager should analyse. The full conn.log and files.log stay on the
##! sensor for investigation; these two extra logs carry only the records
##! that the Wazuh rules act on:
##!
##!   conn_wazuh.log   connections given a ``ukcd_reason`` below
##!   files_wazuh.log  executables, scripts, installers and disk images

@load base/protocols/conn
@load base/frameworks/files
@load ./main

module UKCD;

export {
	## Write conn_wazuh.log.
	const conn_wazuh_log = T &redef;

	## Write files_wazuh.log.
	const files_wazuh_log = T &redef;

	## Copy rejected connection attempts (conn_state REJ). Off by default:
	## scan.zeek reports scans once per source and target, while the
	## per-connection REJ records would raise an alert for every five
	## refused attempts. ZEEK_SHIP_REJECTED=yes turns it on.
	const ship_rejected = F &redef;

	## A connection with an internet host lasting at least this long.
	const long_conn_duration = 1 hr &redef;

	## Bytes sent by an internal host to an internet host in one connection.
	const large_upload_bytes: count = 100000000 &redef;

	## Services on monitored hosts that should not be reachable from the
	## internet.
	const admin_ports: set[port] = {
		22/tcp, 23/tcp, 135/tcp, 139/tcp, 445/tcp, 1433/tcp, 1521/tcp,
		2375/tcp, 2376/tcp, 3306/tcp, 3389/tcp, 3389/udp, 5432/tcp, 5900/tcp,
		5985/tcp, 5986/tcp, 6379/tcp, 9200/tcp, 11211/tcp, 27017/tcp, 161/udp,
		502/tcp, 102/tcp, 20000/tcp, 44818/tcp, 47808/udp,
	} &redef;

	## Services that monitored hosts should not use towards the internet.
	const outbound_risky_ports: set[port] = {
		23/tcp, 135/tcp, 137/udp, 138/udp, 139/tcp, 445/tcp, 1433/tcp,
		3306/tcp, 3389/tcp, 4444/tcp, 5900/tcp, 6667/tcp,
	} &redef;

	## Cleartext protocols that carry credentials.
	const cleartext_ports: set[port] = {
		21/tcp, 23/tcp, 110/tcp, 143/tcp, 512/tcp, 513/tcp, 514/tcp,
	} &redef;

	## MIME types copied to files_wazuh.log.
	const wazuh_mime_types: set[string] = {
		"application/x-dosexec",
		"application/x-executable",
		"application/x-mach-o-executable",
		"application/x-sharedlib",
		"application/x-ms-shortcut",
		"application/java-archive",
		"application/x-java-applet",
		"application/x-java-jnlp-file",
		"application/x-dmg",
		"application/x-rpm",
		"application/x-debian-package",
		"application/vnd.ms-cab-compressed",
		"application/x-python-bytecode",
		"application/x-setupscript",
		"application/x-rar",
		"application/x-7z-compressed",
		"text/x-msdos-batch",
		"text/x-shellscript",
		"text/x-python",
		"text/x-perl",
		"text/x-php",
	} &redef;

	## File names copied to files_wazuh.log whatever their MIME type.
	const wazuh_file_names = /\.([eE][xX][eE]|[dD][lL][lL]|[sS][cC][rR]|[cC][pP][lL]|[mM][sS][iI]|[mM][sS][pP]|[pP][sS]1|[pP][sS][mM]1|[vV][bB][sS]|[vV][bB][eE]|[jJ][sS][eE]|[wW][sS][fF]|[hH][tT][aA]|[bB][aA][tT]|[cC][mM][dD]|[lL][nN][kK]|[iI][sS][oO]|[iI][mM][gG]|[vV][hH][dD][xX]?|[jJ][aA][rR]|[aA][pP][kK])$/ &redef;

	redef record Conn::Info += {
		## Why the connection was copied to conn_wazuh.log: one of
		## inbound_admin_service, outbound_risky_service, large_upload,
		## long_connection, cleartext_service or rejected.
		ukcd_reason: string &log &optional;
	};
}

# TCP states in which the responder answered; UDP and ICMP use SF.
const answered_states: set[string] = { "SF", "S1", "S2", "S3", "RSTO", "RSTR" };

function conn_reason(rec: Conn::Info): string
	{
	if ( ! rec?$conn_state )
		return "";

	local orig = rec$id$orig_h;
	local resp = rec$id$resp_h;
	local rport = rec$id$resp_p;

	if ( rec$conn_state == "REJ" )
		return ship_rejected ? "rejected" : "";

	if ( rec$conn_state !in answered_states )
		return "";

	local orig_external = is_external(orig);
	local resp_external = is_external(resp);

	if ( orig_external && Site::is_local_addr(resp) && rport in admin_ports )
		return "inbound_admin_service";

	if ( Site::is_local_addr(orig) && resp_external && rport in outbound_risky_ports )
		return "outbound_risky_service";

	if ( Site::is_local_addr(orig) && resp_external &&
	     rec?$orig_bytes && rec$orig_bytes >= large_upload_bytes )
		return "large_upload";

	if ( (orig_external || resp_external) &&
	     rec?$duration && rec$duration >= long_conn_duration )
		return "long_connection";

	if ( rport in cleartext_ports && rec?$resp_bytes && rec$resp_bytes > 0 )
		return "cleartext_service";

	return "";
	}

# The conn record is complete at priority 5 and written at -5.
event connection_state_remove(c: connection) &priority=-3
	{
	if ( ! c?$conn )
		return;

	local reason = conn_reason(c$conn);

	if ( reason != "" )
		c$conn$ukcd_reason = reason;
	}

global conn_wazuh_policy: Log::PolicyHook;

hook conn_wazuh_policy(rec: Conn::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$ukcd_reason )
		break;
	}

global files_wazuh_policy: Log::PolicyHook;

hook files_wazuh_policy(rec: Files::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( rec?$mime_type && rec$mime_type in wazuh_mime_types )
		return;

	if ( rec?$filename && wazuh_file_names in rec$filename )
		return;

	break;
	}

event zeek_init() &priority=-5
	{
	if ( conn_wazuh_log )
		Log::add_filter(Conn::LOG, Log::Filter($name="ukcd-wazuh", $path="conn_wazuh",
		                                       $policy=conn_wazuh_policy));

	if ( files_wazuh_log )
		Log::add_filter(Files::LOG, Log::Filter($name="ukcd-wazuh", $path="files_wazuh",
		                                        $policy=files_wazuh_policy));
	}
