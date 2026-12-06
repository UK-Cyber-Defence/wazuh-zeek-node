##! Site roles: which hosts on this network are domain controllers, SCADA
##! masters, engineering workstations and approved targets of administration
##! from the internet.
##!
##! The Wazuh rules grade an event by the role of the hosts involved: a write
##! to a controller from the SCADA master is routine, the same write from an
##! office workstation is not. The roles belong to the site, so they are held
##! here, on the site's own sensor (ZEEK_DOMAIN_CONTROLLERS, ZEEK_ICS_MASTERS,
##! ZEEK_ICS_ENGINEERING, ZEEK_APPROVED_INBOUND_HOSTS), and each record the
##! rules grade carries the role as a field:
##!
##!   ics_wazuh.log      ics_src_role   master, engineering, both or none
##!   dce_rpc_wazuh.log  orig_dc, resp_dc   yes or no
##!   conn_wazuh.log     resp_approved  yes or no, on inbound_admin_service
##!
##! Lists on the Wazuh managers cannot do this where several clients share
##! the managers: two sites that use the same private addresses would share
##! one list, and one site's SCADA master would be trusted on the other.
##!
##! The fields are always written, so that a rule can require "no" or "none"
##! and a record from a sensor too old to write them matches neither.

@load base/protocols/conn
@load base/protocols/dce-rpc

module UKCD;

export {
	## Domain controllers. Directory replication between them is expected.
	const domain_controllers: set[subnet] = {} &redef;

	## SCADA servers, HMIs, historians and other hosts that write to and
	## operate the process all day.
	const ics_masters: set[subnet] = {} &redef;

	## Engineering workstations that program, start, stop and configure
	## controllers.
	const ics_engineering: set[subnet] = {} &redef;

	## Internal hosts that may be reached from the internet on an
	## administrative port, such as an SSH bastion or VPN concentrator.
	const approved_inbound_hosts: set[subnet] = {} &redef;

	## The role of a host that issued an industrial operation: "master",
	## "engineering", "both" or "none".
	global ics_role: function(a: addr): string;

	## "yes" or "no".
	global yes_no: function(b: bool): string;

	redef record DCE_RPC::Info += {
		## Whether the caller is a listed domain controller.
		orig_dc: string &log &optional;
		## Whether the server called is a listed domain controller.
		resp_dc: string &log &optional;
	};

	redef record Conn::Info += {
		## On an inbound_admin_service connection, whether the internal
		## host reached is an approved one.
		resp_approved: string &log &optional;
	};
}

function yes_no(b: bool): string
	{
	return b ? "yes" : "no";
	}

function ics_role(a: addr): string
	{
	local master = a in ics_masters;
	local engineering = a in ics_engineering;

	if ( master && engineering )
		return "both";
	if ( master )
		return "master";
	if ( engineering )
		return "engineering";
	return "none";
	}

# Before any filter writes the record.
hook Log::log_stream_policy(rec: any, id: Log::ID) &priority=10
	{
	if ( id != DCE_RPC::LOG )
		return;

	local r = rec as DCE_RPC::Info;
	r$orig_dc = yes_no(r$id$orig_h in domain_controllers);
	r$resp_dc = yes_no(r$id$resp_h in domain_controllers);
	}
