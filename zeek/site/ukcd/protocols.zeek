##! Weak and unexpected protocol use on the monitored networks.
##!
##!   UKCD::LDAP_Cleartext_Bind  a simple LDAP bind with a password over a
##!                              connection without TLS: the password crosses
##!                              the network in clear
##!   UKCD::SMBv1_In_Use         a server accepted SMB version 1, the dialect
##!                              EternalBlue and WannaCry spread through
##!   UKCD::Unknown_DHCP_Server  a DHCP server not in ``dhcp_servers`` offered
##!                              or assigned an address (only when the list is
##!                              set, through ZEEK_DHCP_SERVERS)
##!
##! Each is reported once per client, server and account (LDAP), server
##! (SMBv1) or server (DHCP) per day.

@load base/frameworks/notice
@load base/protocols/ldap
@load base/protocols/smb
@load base/protocols/dhcp
@load ./main

module UKCD;

export {
	redef enum Notice::Type += {
		LDAP_Cleartext_Bind,
		SMBv1_In_Use,
		Unknown_DHCP_Server,
	};

	## The network's DHCP servers. Empty: DHCP servers are not checked.
	const dhcp_servers: set[addr] = {} &redef;
}

redef Notice::type_suppression_intervals += {
	[LDAP_Cleartext_Bind] = 1 day,
	[SMBv1_In_Use] = 1 day,
	[Unknown_DHCP_Server] = 1 day,
};

# A simple bind with an empty password is an anonymous or unauthenticated
# bind and carries no credential.
event LDAP::bind_request(c: connection, message_id: int, version: int, name: string,
                         authType: LDAP::BindAuthType, authInfo: string)
	{
	if ( authType != LDAP::BindAuthType_BIND_AUTH_SIMPLE || authInfo == "" )
		return;

	local who = name == "" ? "(no name)" : name;

	NOTICE([$note=LDAP_Cleartext_Bind, $conn=c,
	        $msg=fmt("%s sent a password for %s to the LDAP server %s in clear (simple bind without TLS)",
	                 c$id$orig_h, who, c$id$resp_h),
	        $sub=who,
	        $identifier=cat(c$id$orig_h, c$id$resp_h, who)]);
	}

event smb1_negotiate_response(c: connection, hdr: SMB1::Header, response: SMB1::NegotiateResponse)
	{
	local idx = 0xFFFF;

	if ( response?$ntlm )
		idx = response$ntlm$dialect_index;
	else if ( response?$lanman )
		idx = response$lanman$dialect_index;
	else if ( response?$core )
		idx = response$core$dialect_index;

	# 0xFFFF: the server accepted none of the dialects offered.
	if ( idx == 0xFFFF )
		return;

	NOTICE([$note=SMBv1_In_Use, $conn=c,
	        $msg=fmt("%s accepted an SMB version 1 session from %s", c$id$resp_h, c$id$orig_h),
	        $identifier=cat(c$id$resp_h)]);
	}

event DHCP::log_dhcp(rec: DHCP::Info)
	{
	if ( |dhcp_servers| == 0 || ! rec?$server_addr || rec$server_addr in dhcp_servers )
		return;

	local offered = F;

	for ( _, t in rec$msg_types )
		if ( t == "OFFER" || t == "ACK" )
			offered = T;

	if ( ! offered )
		return;

	NOTICE([$note=Unknown_DHCP_Server, $src=rec$server_addr,
	        $msg=fmt("%s, which is not a listed DHCP server, answered a DHCP request%s",
	                 rec$server_addr,
	                 rec?$mac ? fmt(" from %s", rec$mac) : ""),
	        $identifier=cat(rec$server_addr)]);
	}
