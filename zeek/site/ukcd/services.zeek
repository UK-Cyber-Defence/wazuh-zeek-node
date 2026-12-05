##! Use of remote access tools, tunnelling services and file-sharing sites.
##!
##! Ransomware operators and other intruders commonly install a commercial
##! remote access tool for persistence, publish an internal service through a
##! tunnelling service, and take data out through an anonymous file-sharing
##! site before encrypting. Each is visible on the network as a lookup of, or
##! a TLS or HTTP connection to, the service's domain. This script raises:
##!
##!   UKCD::Remote_Access_Tool     AnyDesk, TeamViewer, ScreenConnect and others
##!   UKCD::Tunnel_Service         ngrok, Cloudflare quick tunnels and others
##!   UKCD::File_Sharing_Service   MEGA, transfer.sh, paste sites and others
##!
##! once per host and service per day (``services_suppress``). ``sub`` holds
##! the service's name. Domains of services a client uses legitimately are
##! listed in ``services_allowed`` (ZEEK_ALLOWED_SERVICE_DOMAINS, for example
##! teamviewer.com) and never reported.
##!
##! DNS lookups made by the network's own resolvers on behalf of clients are
##! not attributed to the resolver: a host seen answering DNS queries on port
##! 53 is not reported for the names it looks up.

@load base/frameworks/notice
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/http
@load ./main

module UKCD;

export {
	redef enum Notice::Type += {
		Remote_Access_Tool,
		Tunnel_Service,
		File_Sharing_Service,
	};

	type ServiceInfo: record {
		## remote_access, tunnel or file_sharing
		kind: string;
		## The service's name, reported in the notice's sub field.
		name: string;
	};

	## Registered domains (and longer suffixes) of the services reported.
	const service_domains: table[string] of ServiceInfo = {
		# Remote access and remote management tools.
		["anydesk.com"]              = ServiceInfo($kind="remote_access", $name="AnyDesk"),
		["teamviewer.com"]           = ServiceInfo($kind="remote_access", $name="TeamViewer"),
		["screenconnect.com"]        = ServiceInfo($kind="remote_access", $name="ScreenConnect"),
		["splashtop.com"]            = ServiceInfo($kind="remote_access", $name="Splashtop"),
		["rustdesk.com"]             = ServiceInfo($kind="remote_access", $name="RustDesk"),
		["atera.com"]                = ServiceInfo($kind="remote_access", $name="Atera"),
		["ninjarmm.com"]             = ServiceInfo($kind="remote_access", $name="NinjaOne"),
		["ninjaone.com"]             = ServiceInfo($kind="remote_access", $name="NinjaOne"),
		["logmein.com"]              = ServiceInfo($kind="remote_access", $name="LogMeIn"),
		["logme.in"]                 = ServiceInfo($kind="remote_access", $name="LogMeIn"),
		["gotomypc.com"]             = ServiceInfo($kind="remote_access", $name="GoToMyPC"),
		["remotepc.com"]             = ServiceInfo($kind="remote_access", $name="RemotePC"),
		["zohoassist.com"]           = ServiceInfo($kind="remote_access", $name="Zoho Assist"),
		["remoteutilities.com"]      = ServiceInfo($kind="remote_access", $name="Remote Utilities"),
		["netsupportsoftware.com"]   = ServiceInfo($kind="remote_access", $name="NetSupport"),
		["meshcentral.com"]          = ServiceInfo($kind="remote_access", $name="MeshCentral"),
		["supremocontrol.com"]       = ServiceInfo($kind="remote_access", $name="Supremo"),
		["action1.com"]              = ServiceInfo($kind="remote_access", $name="Action1"),
		["level.io"]                 = ServiceInfo($kind="remote_access", $name="Level"),
		["dwservice.net"]            = ServiceInfo($kind="remote_access", $name="DWService"),
		["remotedesktop.google.com"] = ServiceInfo($kind="remote_access", $name="Chrome Remote Desktop"),
		["remotedesktop-pa.googleapis.com"] = ServiceInfo($kind="remote_access", $name="Chrome Remote Desktop"),
		["parsec.app"]               = ServiceInfo($kind="remote_access", $name="Parsec"),
		["islonline.com"]            = ServiceInfo($kind="remote_access", $name="ISL Online"),
		["islonline.net"]            = ServiceInfo($kind="remote_access", $name="ISL Online"),
		["kaseya.net"]               = ServiceInfo($kind="remote_access", $name="Kaseya VSA"),
		["pulseway.com"]             = ServiceInfo($kind="remote_access", $name="Pulseway"),
		["beyondtrustcloud.com"]     = ServiceInfo($kind="remote_access", $name="BeyondTrust"),
		["bomgarcloud.com"]          = ServiceInfo($kind="remote_access", $name="BeyondTrust"),
		["ammyy.com"]                = ServiceInfo($kind="remote_access", $name="Ammyy Admin"),
		["ultraviewer.net"]          = ServiceInfo($kind="remote_access", $name="UltraViewer"),
		["aeroadmin.com"]            = ServiceInfo($kind="remote_access", $name="AeroAdmin"),
		["getscreen.me"]             = ServiceInfo($kind="remote_access", $name="Getscreen"),
		["hoptodesk.com"]            = ServiceInfo($kind="remote_access", $name="HopToDesk"),
		["swi-tc.com"]               = ServiceInfo($kind="remote_access", $name="N-able Take Control"),
		["beanywhere.com"]           = ServiceInfo($kind="remote_access", $name="N-able Take Control"),

		# Tunnelling, reverse proxy and mesh VPN services.
		["ngrok.io"]                 = ServiceInfo($kind="tunnel", $name="ngrok"),
		["ngrok.com"]                = ServiceInfo($kind="tunnel", $name="ngrok"),
		["ngrok.app"]                = ServiceInfo($kind="tunnel", $name="ngrok"),
		["ngrok-free.app"]           = ServiceInfo($kind="tunnel", $name="ngrok"),
		["ngrok.dev"]                = ServiceInfo($kind="tunnel", $name="ngrok"),
		["ngrok-free.dev"]           = ServiceInfo($kind="tunnel", $name="ngrok"),
		["trycloudflare.com"]        = ServiceInfo($kind="tunnel", $name="Cloudflare quick tunnel"),
		["argotunnel.com"]           = ServiceInfo($kind="tunnel", $name="Cloudflare Tunnel"),
		["localtonet.com"]           = ServiceInfo($kind="tunnel", $name="Localtonet"),
		["localhost.run"]            = ServiceInfo($kind="tunnel", $name="localhost.run"),
		["lhr.life"]                 = ServiceInfo($kind="tunnel", $name="localhost.run"),
		["serveo.net"]               = ServiceInfo($kind="tunnel", $name="Serveo"),
		["pinggy.io"]                = ServiceInfo($kind="tunnel", $name="Pinggy"),
		["pinggy.link"]              = ServiceInfo($kind="tunnel", $name="Pinggy"),
		["loca.lt"]                  = ServiceInfo($kind="tunnel", $name="localtunnel"),
		["bore.pub"]                 = ServiceInfo($kind="tunnel", $name="bore"),
		["playit.gg"]                = ServiceInfo($kind="tunnel", $name="playit.gg"),
		["tunnelmole.net"]           = ServiceInfo($kind="tunnel", $name="Tunnelmole"),
		["portmap.io"]               = ServiceInfo($kind="tunnel", $name="Portmap.io"),
		["pktriot.net"]              = ServiceInfo($kind="tunnel", $name="Packetriot"),
		["devtunnels.ms"]            = ServiceInfo($kind="tunnel", $name="Microsoft Dev Tunnels"),
		["tailscale.com"]            = ServiceInfo($kind="tunnel", $name="Tailscale"),
		["zerotier.com"]             = ServiceInfo($kind="tunnel", $name="ZeroTier"),

		# Anonymous file-sharing and paste sites.
		["mega.nz"]                  = ServiceInfo($kind="file_sharing", $name="MEGA"),
		["mega.co.nz"]               = ServiceInfo($kind="file_sharing", $name="MEGA"),
		["mega.io"]                  = ServiceInfo($kind="file_sharing", $name="MEGA"),
		["transfer.sh"]              = ServiceInfo($kind="file_sharing", $name="transfer.sh"),
		["file.io"]                  = ServiceInfo($kind="file_sharing", $name="file.io"),
		["gofile.io"]                = ServiceInfo($kind="file_sharing", $name="Gofile"),
		["temp.sh"]                  = ServiceInfo($kind="file_sharing", $name="temp.sh"),
		["bashupload.com"]           = ServiceInfo($kind="file_sharing", $name="bashupload"),
		["oshi.at"]                  = ServiceInfo($kind="file_sharing", $name="oshi.at"),
		["pixeldrain.com"]           = ServiceInfo($kind="file_sharing", $name="Pixeldrain"),
		["catbox.moe"]               = ServiceInfo($kind="file_sharing", $name="Catbox"),
		["filebin.net"]              = ServiceInfo($kind="file_sharing", $name="Filebin"),
		["sendspace.com"]            = ServiceInfo($kind="file_sharing", $name="SendSpace"),
		["dropmefiles.com"]          = ServiceInfo($kind="file_sharing", $name="DropMeFiles"),
		["tmpfiles.org"]             = ServiceInfo($kind="file_sharing", $name="tmpfiles.org"),
		["0x0.st"]                   = ServiceInfo($kind="file_sharing", $name="0x0.st"),
		["ufile.io"]                 = ServiceInfo($kind="file_sharing", $name="Ufile"),
		["workupload.com"]           = ServiceInfo($kind="file_sharing", $name="Workupload"),
		["krakenfiles.com"]          = ServiceInfo($kind="file_sharing", $name="KrakenFiles"),
		["limewire.com"]             = ServiceInfo($kind="file_sharing", $name="LimeWire"),
		["pastebin.com"]             = ServiceInfo($kind="file_sharing", $name="Pastebin"),
		["paste.ee"]                 = ServiceInfo($kind="file_sharing", $name="Paste.ee"),
		["rentry.co"]                = ServiceInfo($kind="file_sharing", $name="Rentry"),
		["hastebin.com"]             = ServiceInfo($kind="file_sharing", $name="Hastebin"),
		["dpaste.org"]               = ServiceInfo($kind="file_sharing", $name="dpaste"),
		["controlc.com"]             = ServiceInfo($kind="file_sharing", $name="ControlC"),
		["termbin.com"]              = ServiceInfo($kind="file_sharing", $name="termbin"),
	} &redef;

	## Domains never reported, with every name below them (for example
	## "teamviewer.com"). Use the domains in ``service_domains``.
	const services_allowed: set[string] = {} &redef;

	## A host is reported for a service at most once in this interval.
	const services_suppress = 1 day &redef;
}

redef Notice::type_suppression_intervals += {
	[Remote_Access_Tool] = services_suppress,
	[Tunnel_Service] = services_suppress,
	[File_Sharing_Service] = services_suppress,
};

# Hosts seen answering DNS queries: the network's resolvers.
global dns_resolvers: set[addr] &create_expire=1 day;

function find_service(name: string): ServiceInfo
	{
	local labels = split_string(to_lower(name), /\./);
	local n = |labels|;
	local suffix = "";

	local found = ServiceInfo($kind="", $name="");

	# Try every suffix of two labels or more, shortest first.
	for ( i in labels )
		{
		local idx = n - 1 - i;
		suffix = suffix == "" ? labels[idx] : cat(labels[idx], ".", suffix);

		if ( i < 1 )
			next;

		if ( suffix in services_allowed )
			return ServiceInfo($kind="", $name="");

		if ( found$kind == "" && suffix in service_domains )
			found = service_domains[suffix];
		}

	return found;
	}

function report_service(c: connection, host: addr, name: string, where: string)
	{
	local s = find_service(name);

	if ( s$kind == "" )
		return;

	local note: Notice::Type;
	local what: string;

	switch ( s$kind )
		{
		case "remote_access":
			note = Remote_Access_Tool;
			what = "remote access tool";
			break;
		case "tunnel":
			note = Tunnel_Service;
			what = "tunnelling service";
			break;
		default:
			note = File_Sharing_Service;
			what = "file-sharing site";
			break;
		}

	NOTICE([$note=note, $conn=c, $src=host,
	        $msg=fmt("%s contacted the %s %s (%s, %s)", host, what, s$name, name, where),
	        $sub=s$name,
	        $identifier=cat(host, s$name)]);
	}

event dns_message(c: connection, is_orig: bool, msg: dns_msg, len: count)
	{
	if ( ! is_orig && (c$id$resp_p == 53/udp || c$id$resp_p == 53/tcp) )
		add dns_resolvers[c$id$resp_h];
	}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	if ( c$id$orig_h in dns_resolvers || ! Site::is_local_addr(c$id$orig_h) )
		return;

	report_service(c, c$id$orig_h, query, "DNS");
	}

event ssl_extension_server_name(c: connection, is_client: bool, names: string_vec)
	{
	if ( ! is_client || ! Site::is_local_addr(c$id$orig_h) )
		return;

	for ( _, n in names )
		report_service(c, c$id$orig_h, n, "TLS");
	}

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( is_orig && name == "HOST" && Site::is_local_addr(c$id$orig_h) )
		report_service(c, c$id$orig_h, split_string1(value, /:/)[0], "HTTP");
	}
