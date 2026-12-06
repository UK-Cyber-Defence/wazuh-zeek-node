##! Industrial control system (ICS) operations for the Wazuh agent.
##!
##! ICS protocols are chatty: a SCADA master polls every outstation every
##! few seconds, and nearly all of that traffic is routine reads. The full
##! protocol logs stay on the sensor for investigation; ics_wazuh.log carries
##! one normalised record for each operation that changes a process or a
##! controller, gives away reconnaissance, or fails. Every record has:
##!
##!   ics_protocol   modbus, dnp3, bacnet, enip, s7comm, s7comm_plus, opcua,
##!                  mqtt, ge_srtp, omron_fins, roc_plus, hart_ip,
##!                  profinet_io_cm, synchrophasor, bsap or genisys
##!   ics_category   discovery     identification and enumeration
##!                  write         a change to process data or a variable
##!                  operate       a command to a field output (DNP3 CROB)
##!                  state_change  stop, start, restart, reset, hold, or a
##!                                device told to stop communicating
##!                  program       logic, block, file or firmware transfer
##!                  config        configuration and clock changes
##!                  auth          passwords and sign-ins
##!                  auth_failure  a refused password or sign-in
##!                  diagnostic    diagnostic functions
##!                  exception     error and exception responses
##!                  device_event  a condition the device itself reports,
##!                                such as a DNP3 outstation's restart
##!   ics_operation  the protocol's own name for the operation
##!   ics_detail     what was addressed or changed (never a password)
##!   ics_unit       the unit, station or device addressed, when known
##!   ics_status     the result, when it is not a plain success
##!   ics_src        the host that issued the operation
##!   ics_src_role   that host's role on this site (site-roles.zeek): master,
##!                  engineering, both or none
##!   ics_dst        the host it was issued to
##!   ics_direction  internal, inbound, outbound or external
##!   ics_repeats    identical records suppressed since the last one
##!
##! Zeek's own Modbus, DNP3 and MQTT analysers are always used; Zeek's
##! Modbus request events give writes their addresses and values and
##! diagnostics their sub-function. When ZEEK_ICS=yes the CISA ICSNPP
##! parsers are loaded before this script and the handlers for them below
##! come into force; DNP3 records then carry control details too.
##!
##! A record is written once per ics_repeat_interval for each combination of
##! requester, target, protocol, operation, unit and status; the number of
##! repeats in between is given on the next record. Refused sign-ins repeat
##! after ics_auth_failure_interval instead, so that password guessing still
##! reaches Wazuh as a series of records. Each Zeek worker keeps its
##! own count, so with several workers a repeat can appear once per worker.

@load base/protocols/modbus
@load base/protocols/dnp3
@load base/protocols/mqtt
@load ./main

module UKCD;

export {
	redef enum Log::ID += { ICS_LOG };

	## Write ics_wazuh.log.
	const ics_wazuh_log = T &redef;

	## How long identical ICS records are suppressed for.
	const ics_repeat_interval = 10 min &redef;

	## How long identical auth_failure records are suppressed for.
	const ics_auth_failure_interval = 10 sec &redef;

	## Largest number of distinct records tracked for suppression. Above
	## this the table is cleared, so nothing is lost, only repeated.
	const ics_track_limit = 200000 &redef;

	## Longest ics_detail written; longer details are cut short.
	const ics_detail_limit = 256 &redef;

	type ICSInfo: record {
		ts:            time    &log;
		uid:           string  &log &optional;
		id:            conn_id &log &optional;
		ics_protocol:  string  &log;
		ics_category:  string  &log;
		ics_operation: string  &log;
		ics_detail:    string  &log &optional;
		ics_unit:      string  &log &optional;
		ics_status:    string  &log &optional;
		ics_src:       addr    &log;
		ics_src_role:  string  &log &optional;
		ics_dst:       addr    &log;
		ics_direction: string  &log;
		ics_repeats:   count   &log &optional;
	};

	global log_ics: event(rec: ICSInfo);
	global ics_log_policy: Log::PolicyHook;

	## Writes an ICS record, subject to repeat suppression. The handlers
	## below call this; site scripts may call it for other protocols.
	global ics_report: function(rec: ICSInfo);
}

type ICSSeen: record {
	last:       time;
	suppressed: count &default=0;
};

global ics_seen: table[string] of ICSSeen &create_expire=1 day;

# OPC UA security policy of each connection, from its OpenSecureChannel.
global opcua_policy: table[string] of string &create_expire=1 day;

function ics_direction(src: addr, dst: addr): string
	{
	local src_ext = is_external(src);
	local dst_ext = is_external(dst);

	if ( src_ext && dst_ext )
		return "external";
	if ( src_ext )
		return "inbound";
	if ( dst_ext )
		return "outbound";
	return "internal";
	}

function ics_clean(s: string): string
	{
	# Keep details printable and bounded; Zeek escapes the rest in JSON.
	local out = gsub(s, /[[:cntrl:]]/, " ");
	if ( |out| > ics_detail_limit )
		out = out[:ics_detail_limit] + "...";
	return out;
	}

function ics_report(rec: ICSInfo)
	{
	if ( ! ics_wazuh_log )
		return;

	rec$ics_direction = ics_direction(rec$ics_src, rec$ics_dst);
	rec$ics_src_role = ics_role(rec$ics_src);

	if ( rec?$ics_detail )
		{
		if ( rec$ics_detail == "" )
			delete rec$ics_detail;
		else
			rec$ics_detail = ics_clean(rec$ics_detail);
		}

	if ( rec?$ics_status && rec$ics_status == "" )
		delete rec$ics_status;

	local key = cat(rec$ics_src, "|", rec$ics_dst, "|", rec$ics_protocol, "|",
	                rec$ics_operation, "|", rec?$ics_unit ? rec$ics_unit : "", "|",
	                rec?$ics_status ? rec$ics_status : "");

	if ( key in ics_seen )
		{
		local seen = ics_seen[key];
		local wait = rec$ics_category == "auth_failure" ? ics_auth_failure_interval
		                                                 : ics_repeat_interval;
		if ( rec$ts - seen$last < wait )
			{
			++seen$suppressed;
			return;
			}

		if ( seen$suppressed > 0 )
			rec$ics_repeats = seen$suppressed;

		seen$last = rec$ts;
		seen$suppressed = 0;
		}
	else
		{
		if ( |ics_seen| >= ics_track_limit )
			clear_table(ics_seen);
		ics_seen[key] = ICSSeen($last=rec$ts);
		}

	Log::write(ICS_LOG, rec);
	}

# Shorthand for the handlers below.
function ics(ts: time, uid: string, cid: conn_id, src: addr, dst: addr,
             protocol: string, category: string, operation: string,
             detail: string, unit: string, status: string)
	{
	local rec = ICSInfo($ts=ts, $uid=uid, $id=cid, $ics_protocol=protocol,
	                    $ics_category=category, $ics_operation=operation,
	                    $ics_src=src, $ics_dst=dst, $ics_direction="");
	if ( detail != "" )
		rec$ics_detail = detail;
	if ( unit != "" )
		rec$ics_unit = unit;
	if ( status != "" )
		rec$ics_status = status;
	ics_report(rec);
	}

# =================================================================== Modbus ==

const modbus_categories: table[string] of string = {
	["WRITE_SINGLE_COIL"]             = "write",
	["WRITE_SINGLE_REGISTER"]         = "write",
	["WRITE_MULTIPLE_COILS"]          = "write",
	["WRITE_MULTIPLE_REGISTERS"]      = "write",
	["MASK_WRITE_REGISTER"]           = "write",
	["READ_WRITE_MULTIPLE_REGISTERS"] = "write",
	["WRITE_FILE_RECORD"]             = "write",
	["DIAGNOSTICS"]                   = "diagnostic",
	["GET_COMM_EVENT_COUNTER"]        = "diagnostic",
	["GET_COMM_EVENT_LOG"]            = "diagnostic",
	["REPORT_SLAVE_ID"]               = "discovery",
	["REPORT_LOCAL_ADDRESS"]          = "discovery",
	["ENCAP_INTERFACE_TRANSPORT"]     = "discovery",
	["PROGRAM_484"]                   = "program",
	["PROGRAM_584_984"]               = "program",
	["PROGRAM_584_984_2"]             = "program",
	["PROGRAM_884_U84"]               = "program",
	["PROGRAM_CONCEPT"]               = "program",
	["PROGRAM_UNITY"]                 = "program",
	["MULTIPLE_FUNCTION_CODES"]       = "program",
	["FIRMWARE_REPLACEMENT"]          = "program",
	["RESET_COMM_LINK_884_U84"]       = "state_change",
	["OBJECT_MESSAGING"]              = "config",
};

# Functions the ICSNPP Modbus parser reports in more detail.
const modbus_detailed_functions: set[string] = {
	"WRITE_SINGLE_COIL", "WRITE_SINGLE_REGISTER", "WRITE_MULTIPLE_COILS",
	"WRITE_MULTIPLE_REGISTERS", "MASK_WRITE_REGISTER",
	"READ_WRITE_MULTIPLE_REGISTERS", "WRITE_FILE_RECORD", "DIAGNOSTICS",
};

const modbus_state_diagnostics: set[string] = {
	"Restart Communications Option", "Force Listen Only Mode",
};

const modbus_config_diagnostics: set[string] = {
	"Change ASCII Input Delimiter", "Clear Counters and Diagnostic Register",
	"Clear Overrun Counter and Flag",
};

@ifndef ( Modbus_Extended::LOG_DETAILED )
# Without the ICSNPP Modbus parser, modbus.log names only the function.
# Zeek's own request events carry the addresses, values and diagnostics
# sub-function, so these functions are reported from the events instead,
# in the form the ICSNPP handler below uses.
const modbus_event_functions: set[string] = {
	"WRITE_SINGLE_COIL", "WRITE_SINGLE_REGISTER", "WRITE_MULTIPLE_COILS",
	"WRITE_MULTIPLE_REGISTERS", "MASK_WRITE_REGISTER",
	"READ_WRITE_MULTIPLE_REGISTERS", "DIAGNOSTICS",
};

const modbus_diagnostic_names: table[count] of string = {
	[0]  = "Return Query Data",
	[1]  = "Restart Communications Option",
	[2]  = "Return Diagnostic Register",
	[3]  = "Change ASCII Input Delimiter",
	[4]  = "Force Listen Only Mode",
	[10] = "Clear Counters and Diagnostic Register",
	[11] = "Return Bus Message Count",
	[12] = "Return Bus Communication Error Count",
	[13] = "Return Bus Exception Error Count",
	[14] = "Return Slave Message Count",
	[15] = "Return Slave No Response Count",
	[16] = "Return Slave NAK Count",
	[17] = "Return Slave Busy Count",
	[18] = "Return Bus Character Overrun Count",
	[20] = "Clear Overrun Counter and Flag",
} &default=function(n: count): string { return fmt("Sub-function %d", n); };

function modbus_event_values(v: ModbusRegisters): string
	{
	local parts: vector of string = vector();
	for ( i in v )
		{
		if ( i >= 16 )
			{
			parts += "...";
			break;
			}
		parts += cat(v[i]);
		}
	return join_string_vec(parts, ",");
	}

function modbus_event(c: connection, h: ModbusHeaders, category: string,
                      func: string, detail: string)
	{
	ics(network_time(), c$uid, c$id, c$id$orig_h, c$id$resp_h, "modbus",
	    category, func, detail, cat(h$uid), "");
	}

event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders, address: count, value: bool)
	{
	modbus_event(c, headers, "write", "WRITE_SINGLE_COIL",
	             fmt("address %d values %s", address, value ? "ON" : "OFF"));
	}

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders, address: count, value: count)
	{
	modbus_event(c, headers, "write", "WRITE_SINGLE_REGISTER",
	             fmt("address %d values %d", address, value));
	}

event modbus_write_multiple_coils_request(c: connection, headers: ModbusHeaders, start_address: count, coils: ModbusCoils)
	{
	modbus_event(c, headers, "write", "WRITE_MULTIPLE_COILS",
	             fmt("address %d quantity %d", start_address, |coils|));
	}

event modbus_write_multiple_registers_request(c: connection, headers: ModbusHeaders, start_address: count, registers: ModbusRegisters)
	{
	modbus_event(c, headers, "write", "WRITE_MULTIPLE_REGISTERS",
	             fmt("address %d quantity %d values %s", start_address, |registers|,
	                 modbus_event_values(registers)));
	}

event modbus_mask_write_register_request(c: connection, headers: ModbusHeaders, address: count, and_mask: count, or_mask: count)
	{
	modbus_event(c, headers, "write", "MASK_WRITE_REGISTER",
	             fmt("address %d and-mask 0x%04x or-mask 0x%04x", address, and_mask, or_mask));
	}

event modbus_read_write_multiple_registers_request(c: connection, headers: ModbusHeaders,
                                                    read_start_address: count, read_quantity: count,
                                                    write_start_address: count, write_registers: ModbusRegisters)
	{
	modbus_event(c, headers, "write", "READ_WRITE_MULTIPLE_REGISTERS",
	             fmt("address %d quantity %d values %s", write_start_address, |write_registers|,
	                 modbus_event_values(write_registers)));
	}

event modbus_diagnostics_request(c: connection, headers: ModbusHeaders, subfunction: count, data: string)
	{
	local detail = modbus_diagnostic_names[subfunction];
	local category = "diagnostic";

	# Forcing listen-only mode silences the device; restarting its
	# communications resets it.
	if ( detail in modbus_state_diagnostics )
		category = "state_change";
	else if ( detail in modbus_config_diagnostics )
		category = "config";

	modbus_event(c, headers, category, "DIAGNOSTICS", detail);
	}
@endif

function ics_modbus(rec: Modbus::Info)
	{
	if ( ! rec?$func )
		return;

	local func = rec$func;
	local status = rec?$exception ? rec$exception : "";
	local unit = rec?$unit ? cat(rec$unit) : "";

	if ( /_EXCEPTION$/ in func || status != "" )
		{
		func = sub(func, /_EXCEPTION$/, "");
		# An unknown function's exception carries the code with its top bit
		# set (unknown-193 for function 65); report the function asked for.
		if ( /^unknown-[0-9]+$/ in func )
			{
			local code = to_count(sub(func, /^unknown-/, ""));
			if ( code >= 128 )
				func = fmt("unknown-%d", code - 128);
			}
		ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "modbus",
		    "exception", func, "", unit, status != "" ? status : "EXCEPTION");
		return;
		}

	if ( func !in modbus_categories )
		return;

@ifdef ( Modbus_Extended::LOG_DETAILED )
	if ( func in modbus_detailed_functions )
		return;
@endif
@ifndef ( Modbus_Extended::LOG_DETAILED )
	if ( func in modbus_event_functions )
		return;
@endif

	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "modbus",
	    modbus_categories[func], func, "", unit, status);
	}

@ifdef ( Modbus_Extended::LOG_DETAILED )
function join_counts(v: vector of count, limit: count): string
	{
	local parts: vector of string = vector();
	for ( i in v )
		{
		if ( i >= limit )
			{
			parts += "...";
			break;
			}
		parts += cat(v[i]);
		}
	return join_string_vec(parts, ",");
	}

function ics_modbus_detailed(rec: Modbus_Extended::Modbus_Detailed)
	{
	if ( ! rec?$func || rec$func !in modbus_detailed_functions )
		return;

	# Reported with its write range from its own log below.
	if ( rec$func == "READ_WRITE_MULTIPLE_REGISTERS" )
		return;

	# Exceptions come from the native Modbus log.
	if ( rec?$exception_code )
		return;

	local func = rec$func;
	local category = modbus_categories[func];
	local detail = "";

	if ( func == "DIAGNOSTICS" )
		{
		if ( ! rec?$request_subfunction_code )
			return;
		detail = rec$request_subfunction_code;
		if ( detail in modbus_state_diagnostics )
			category = "state_change";
		else if ( detail in modbus_config_diagnostics )
			category = "config";
		}
	else
		{
		local parts: vector of string = vector();
		if ( rec?$address )
			parts += fmt("address %d", rec$address);
		if ( rec?$quantity )
			parts += fmt("quantity %d", rec$quantity);
		if ( rec?$request_values && |rec$request_values| > 0 )
			parts += "values " + join_counts(rec$request_values, 16);
		detail = join_string_vec(parts, " ");
		}

	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "modbus",
	    category, func, detail, rec?$unit ? cat(rec$unit) : "", "");
	}

function ics_modbus_rwmr(rec: Modbus_Extended::Read_Write_Multiple_Registers)
	{
	if ( ! rec?$is_orig || ! rec$is_orig || ! rec?$source_h || ! rec?$destination_h )
		return;

	local parts: vector of string = vector();
	if ( rec?$write_start_address )
		parts += fmt("address %d", rec$write_start_address);
	if ( rec?$write_registers && |rec$write_registers| > 0 )
		parts += fmt("quantity %d values %s", |rec$write_registers|,
		             join_counts(rec$write_registers, 16));

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "modbus",
	    "write", "READ_WRITE_MULTIPLE_REGISTERS", join_string_vec(parts, " "),
	    rec?$unit ? cat(rec$unit) : "", "");
	}
@endif

# ===================================================================== DNP3 ==

const dnp3_categories: table[string] of string = {
	["WRITE"]               = "config",
	["SELECT"]              = "operate",
	["OPERATE"]             = "operate",
	["DIRECT_OPERATE"]      = "operate",
	["DIRECT_OPERATE_NR"]   = "operate",
	["COLD_RESTART"]        = "state_change",
	["WARM_RESTART"]        = "state_change",
	["INITIALIZE_DATA"]     = "state_change",
	["INITIALIZE_APPL"]     = "state_change",
	["START_APPL"]          = "state_change",
	["STOP_APPL"]           = "state_change",
	["SAVE_CONFIG"]         = "config",
	["ENABLE_UNSOLICITED"]  = "config",
	["DISABLE_UNSOLICITED"] = "config",
	["ASSIGN_CLASS"]        = "config",
	["ACTIVATE_CONFIG"]     = "config",
	["OPEN_FILE"]           = "program",
	["CLOSE_FILE"]          = "program",
	["DELETE_FILE"]         = "program",
	["GET_FILE_INFO"]       = "program",
	["AUTHENTICATE_FILE"]   = "program",
	["ABORT_FILE"]          = "program",
};

# SELECT only arms an output; the OPERATE that follows is what acts.
const dnp3_skip: set[string] = { "SELECT" };

const dnp3_control_functions: set[string] = {
	"SELECT", "OPERATE", "DIRECT_OPERATE", "DIRECT_OPERATE_NR",
};

@ifndef ( DNP3_Extended::LOG_CONTROL )
# Without the ICSNPP DNP3 parser, dnp3.log names only the function. Zeek's
# own events give a control relay output's index and command, held here by
# connection until the request's dnp3.log record is written.
global dnp3_control_detail: table[string] of string &create_expire=2 min;
global dnp3_last_index: table[string] of count &create_expire=2 min;

const dnp3_crob_codes: table[count] of string = {
	[0] = "Nul", [1] = "Pulse On", [2] = "Pulse Off", [3] = "Latch On", [4] = "Latch Off",
} &default=function(n: count): string { return fmt("Code %d", n); };

event dnp3_application_request_header(c: connection, is_orig: bool, application: count, fc: count)
	{
	delete dnp3_last_index[c$uid];
	}

event dnp3_object_header(c: connection, is_orig: bool, obj_type: count, qua_field: count,
                         number: count, rf_low: count, rf_high: count)
	{
	# Qualifiers 0x00 and 0x01 give the first index as a range.
	if ( qua_field <= 0x01 )
		dnp3_last_index[c$uid] = rf_low;
	}

event dnp3_object_prefix(c: connection, is_orig: bool, prefix_value: count)
	{
	dnp3_last_index[c$uid] = prefix_value;
	}

event dnp3_crob(c: connection, is_orig: bool, control_code: count, count8: count,
                on_time: count, off_time: count, status_code: count)
	{
	if ( ! is_orig )
		return;

	local detail = "CROB";
	if ( c$uid in dnp3_last_index )
		detail += fmt(" index %d", dnp3_last_index[c$uid]);
	if ( control_code & 0x40 != 0 )
		detail += " Close";
	else if ( control_code & 0x80 != 0 )
		detail += " Trip";
	detail += " " + dnp3_crob_codes[control_code & 0x0F];
	if ( count8 > 1 )
		detail += fmt(" x%d", count8);
	dnp3_control_detail[c$uid] = detail;
	}
@endif

function ics_dnp3(rec: DNP3::Info)
	{
	if ( rec?$fc_request && rec$fc_request in dnp3_categories &&
	     rec$fc_request !in dnp3_skip )
		{
		local skip = F;
@ifdef ( DNP3_Extended::LOG_CONTROL )
		# The ICSNPP control log gives the output, index and command.
		skip = rec$fc_request in dnp3_control_functions;
@endif
		local detail = "";
@ifndef ( DNP3_Extended::LOG_CONTROL )
		if ( rec$fc_request in dnp3_control_functions && rec$uid in dnp3_control_detail )
			{
			detail = dnp3_control_detail[rec$uid];
			delete dnp3_control_detail[rec$uid];
			}
@endif
		if ( ! skip )
			ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "dnp3",
			    dnp3_categories[rec$fc_request], rec$fc_request, detail, "", "");
		}

	if ( ! rec?$iin )
		return;

	# Internal indications from the outstation (IEEE 1815 4.2.2.7.2):
	# IIN1.7 device restart, IIN1.6 device trouble, IIN2.0-2 request errors.
	local outstation = rec$id$resp_h;
	local master = rec$id$orig_h;
	local request = rec?$fc_request ? rec$fc_request : "";

	if ( (rec$iin & 0x8000) != 0 )
		ics(rec$ts, rec$uid, rec$id, outstation, master, "dnp3", "device_event",
		    "DEVICE_RESTART", "outstation reports it has restarted", "", "");

	if ( (rec$iin & 0x4000) != 0 )
		ics(rec$ts, rec$uid, rec$id, outstation, master, "dnp3", "device_event",
		    "DEVICE_TROUBLE", "outstation reports an abnormal condition", "", "");

	if ( (rec$iin & 0x0007) != 0 && request != "" )
		{
		local errs: vector of string = vector();
		if ( (rec$iin & 0x0001) != 0 ) errs += "NO_FUNC_CODE_SUPPORT";
		if ( (rec$iin & 0x0002) != 0 ) errs += "OBJECT_UNKNOWN";
		if ( (rec$iin & 0x0004) != 0 ) errs += "PARAMETER_ERROR";
		ics(rec$ts, rec$uid, rec$id, master, outstation, "dnp3", "exception",
		    request, "", "", join_string_vec(errs, ","));
		}
	}

@ifdef ( DNP3_Extended::LOG_CONTROL )
function ics_dnp3_control(rec: DNP3_Extended::Control)
	{
	if ( ! rec?$function_code || ! rec?$is_orig || ! rec?$source_h || ! rec?$destination_h )
		return;

	if ( rec$is_orig )
		{
		if ( rec$function_code !in dnp3_control_functions || rec$function_code in dnp3_skip )
			return;

		local detail = rec?$block_type ? rec$block_type : "";
		if ( rec?$index_number )
			detail += fmt(" index %d", rec$index_number);
		if ( rec?$trip_control_code && rec$trip_control_code != "Nul" )
			detail += " " + rec$trip_control_code;
		if ( rec?$operation_type && rec$operation_type != "Nul" )
			detail += " " + rec$operation_type;
		if ( rec?$execute_count && rec$execute_count > 1 )
			detail += fmt(" x%d", rec$execute_count);

		ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "dnp3",
		    "operate", rec$function_code, detail, "", "");
		}
	else if ( rec?$status_code && rec$status_code != "Success" )
		{
		local idx = rec?$index_number ? fmt("index %d", rec$index_number) : "";
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "dnp3",
		    "exception", "CONTROL", idx, "", rec$status_code);
		}
	}
@endif

# ===================================================================== MQTT ==

function ics_mqtt_connect(rec: MQTT::ConnectInfo)
	{
	local status = rec?$connect_status ? rec$connect_status : "";
	local accepted = status == "Connection Accepted";

	# Accepted connections matter only when they cross the perimeter.
	if ( accepted && ! is_external(rec$id$orig_h) )
		return;

	local detail = rec?$client_id ? "client " + rec$client_id : "";
	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "mqtt",
	    accepted ? "auth" : "auth_failure", "CONNECT", detail, "", accepted ? "" : status);
	}

# =================================================================== BACnet ==

@ifdef ( Bacnet::LOG_BACNET )
const bacnet_categories: table[string] of string = {
	["who_is"]                         = "discovery",
	["who_has"]                        = "discovery",
	["who_is_router_to_network"]       = "discovery",
	["write_property_multiple"]        = "write",
	["atomic_write_file"]              = "program",
	# Front ends read trend and log files this way all day.
	["atomic_read_file"]               = "discovery",
	["create_object"]                  = "config",
	["delete_object"]                  = "config",
	["add_list_element"]               = "config",
	["remove_list_element"]            = "config",
	["time_synchronization"]           = "config",
	["utc_time_synchronization"]       = "config",
	["confirmed_private_transfer"]     = "config",
	["unconfirmed_private_transfer"]   = "config",
	["initialize_routing_table"]       = "config",
};

const bacnet_requests: set[string] = { "CONFIRMED_REQUEST", "UNCONFIRMED_REQUEST", "NPDU" };
const bacnet_errors: set[string] = { "ERROR_PDU", "REJECT_PDU", "ABORT_PDU" };

function ics_bacnet(rec: Bacnet::BACnet_Header)
	{
	if ( ! rec?$pdu_type || ! rec?$source_h || ! rec?$destination_h )
		return;

	local service = rec?$pdu_service ? rec$pdu_service : "";

	if ( rec$pdu_type in bacnet_requests )
		{
		if ( service in bacnet_categories )
			ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "bacnet",
			    bacnet_categories[service], service, "", "", "");
		return;
		}

	if ( rec$pdu_type in bacnet_errors )
		{
		local result = rec?$result_code ? rec$result_code : rec$pdu_type;
		local category = /password/ in result ? "auth_failure" : "exception";
		# The error travels back from the device to the requester.
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "bacnet",
		    category, service != "" ? service : rec$pdu_type, "", "", result);
		}
	}

function ics_bacnet_property(rec: Bacnet::BACnet_Property)
	{
	if ( ! rec?$pdu_service || rec$pdu_service != "write-property" ||
	     ! rec?$source_h || ! rec?$destination_h )
		return;

	local detail = "";
	if ( rec?$object_type )
		detail = rec$object_type;
	if ( rec?$instance_number )
		detail += fmt(" %d", rec$instance_number);
	if ( rec?$property )
		detail += " " + rec$property;
	if ( rec?$value )
		detail += " = " + rec$value;

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "bacnet",
	    "write", "write_property", detail, "", "");
	}

# Reinitialisation states that move configuration rather than restart.
const bacnet_backup_states: set[string] = {
	"startbackup", "endbackup", "startrestore", "endrestore", "abortrestore",
	"activate_changes",
};

function ics_bacnet_device_control(rec: Bacnet::BACnet_Device_Control)
	{
	if ( ! rec?$is_orig || ! rec$is_orig || ! rec?$pdu_service ||
	     ! rec?$source_h || ! rec?$destination_h )
		return;

	local state = rec?$device_state ? rec$device_state : "";
	local detail = state != "" ? "state " + state : "";
	if ( rec?$time_duration && rec$time_duration > 0 )
		detail += fmt(" for %d minutes", rec$time_duration);
	# Record only whether a password was given, never the password.
	if ( rec?$password )
		detail += rec$password != "" ? " (password supplied)" : " (no password)";

	local category = "state_change";
	if ( rec$pdu_service == "reinitialize_device" && state in bacnet_backup_states )
		category = "program";

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "bacnet",
	    category, rec$pdu_service, detail, "", "");
	}
@endif

# ======================================================= EtherNet/IP and CIP ==

@ifdef ( ENIP::LOG_ENIP )
const enip_discovery: set[string] = { "List Identity", "List Services", "List Interfaces" };

function ics_enip(rec: ENIP::ENIP_Header)
	{
	if ( ! rec?$enip_command || ! rec?$source_h || ! rec?$destination_h || ! rec?$is_orig )
		return;

	if ( rec$is_orig && rec$enip_command in enip_discovery )
		ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "enip",
		    "discovery", rec$enip_command, "", "", "");
	else if ( ! rec$is_orig && rec?$enip_status && rec$enip_status != "Success" )
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "enip",
		    "exception", rec$enip_command, "", "", rec$enip_status);
	}

const cip_categories: table[string] of string = {
	["0x02"] = "write",         # Set Attributes All
	["0x04"] = "write",         # Set Attribute List
	["0x10"] = "write",         # Set Attribute Single
	["0x19"] = "write",         # Set Member
	["0x1a"] = "write",         # Insert Member
	["0x1b"] = "write",         # Remove Member
	["0x4d"] = "write",         # Write Tag (Logix)
	["0x4e"] = "write",         # Read Modify Write Tag (Logix)
	["0x53"] = "write",         # Write Tag Fragmented (Logix)
	["0x05"] = "state_change",  # Reset
	["0x06"] = "state_change",  # Start
	["0x07"] = "state_change",  # Stop
	["0x08"] = "config",        # Create
	["0x09"] = "config",        # Delete
	["0x0d"] = "config",        # Apply Attributes
	["0x15"] = "config",        # Restore
	["0x16"] = "config",        # Save
};

const cip_logix_names: table[string] of string = {
	["0x4d"] = "Write Tag",
	["0x4e"] = "Read Modify Write Tag",
	["0x53"] = "Write Tag Fragmented",
};

function ics_cip(rec: ENIP::CIP_Header)
	{
	if ( ! rec?$direction || ! rec?$source_h || ! rec?$destination_h )
		return;

	local code = rec?$cip_service_code ? to_lower(rec$cip_service_code) : "";
	local service = code in cip_logix_names ? cip_logix_names[code] :
	                (rec?$cip_service ? rec$cip_service : code);

	if ( rec$direction == "request" )
		{
		if ( code !in cip_categories )
			return;

		local path = rec?$class_name && rec$class_name != "unknown" ? rec$class_name :
		             (rec?$class_id ? "class " + rec$class_id : "");
		if ( rec?$instance_id )
			path += " instance " + rec$instance_id;
		if ( rec?$attribute_id )
			path += " attribute " + rec$attribute_id;

		ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "enip",
		    cip_categories[code], service, path, "", "");
		}
	else if ( rec?$cip_status && rec$cip_status != "Success" )
		{
		local st = rec$cip_status;
		if ( rec?$cip_extended_status && rec$cip_extended_status != "" )
			st += ": " + rec$cip_extended_status;
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "enip",
		    "exception", service, "", "", st);
		}
	}
@endif

# ====================================================== S7comm and S7comm-plus ==

@ifdef ( S7COMM::LOG_S7COMM )
# Job functions; upload and download are reported from the upload log.
const s7_job_categories: table[string] of string = {
	["Write Variable"] = "write",
	["PLC Stop"]       = "state_change",
	["PLC Control"]    = "program",
};

const s7_transfer_functions: set[string] = {
	"Request Download", "Download Block", "Download Ended",
	"Start Upload", "Upload", "End Upload",
};

const s7_userdata_categories: table[string] of string = {
	["PLC Password"]           = "auth",
	["Cancel Password"]        = "auth",
	["Set Clock"]              = "config",
	["Set Clock (2)"]          = "config",
	["Read SZL"]               = "discovery",
	["List Blocks"]            = "discovery",
	["List Blocks of Type"]    = "discovery",
	["Get Block Info"]         = "discovery",
	["Modify Variable"]        = "write",
	["Force"]                  = "write",
	["Force Selection"]        = "write",
	["Memory Reset"]           = "state_change",
	["Exit HOLD"]              = "state_change",
	["Breakpoint"]             = "state_change",
	["Stop"]                   = "state_change",
	["Warm Restart"]           = "state_change",
	["Run"]                    = "state_change",
	["Hot Restart"]            = "state_change",
	["Hold"]                   = "state_change",
	["Cold Restart"]           = "state_change",
};

function ics_s7comm(rec: S7COMM::S7COMM)
	{
	if ( ! rec?$rosctr_name || ! rec?$source_h || ! rec?$destination_h )
		return;

	local func = rec?$function_name ? rec$function_name : "";
	local subfunc = rec?$subfunction_name ? rec$subfunction_name : "";
	local error = rec?$error_class && rec$error_class != "No error" ? rec$error_class : "";
	if ( error != "" && rec?$error_code && rec$error_code != "" )
		error += " " + rec$error_code;

	if ( rec$rosctr_name == "Job-Request" )
		{
		if ( func !in s7_job_categories )
			return;

		local category = s7_job_categories[func];
		if ( func == "PLC Control" && subfunc == "PLC Start / Stop" )
			category = "state_change";

		ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "s7comm",
		    category, func, subfunc, "", "");
		return;
		}

	if ( rec$rosctr_name == "User-Data" )
		{
		if ( subfunc !in s7_userdata_categories )
			return;

		if ( /^Request: / in func || /^Push: / in func )
			{
			ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "s7comm",
			    s7_userdata_categories[subfunc], subfunc,
			    sub(func, /^[A-Za-z]+: /, ""), "", "");
			}
		else if ( error != "" )
			{
			local kind = s7_userdata_categories[subfunc] == "auth" ? "auth_failure" : "exception";
			ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "s7comm",
			    kind, subfunc, "", "", error);
			}
		return;
		}

	# ACK and ACK-Data travel back from the PLC to the requester.
	if ( error != "" && func != "" )
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "s7comm",
		    "exception", func, subfunc, "", error);
	}

function ics_s7comm_transfer(rec: S7COMM::S7COMM_UPLOAD_DOWNLOAD)
	{
	if ( ! rec?$rosctr || rec$rosctr != "Job-Request" || ! rec?$function_name ||
	     ! rec?$source_h || ! rec?$destination_h )
		return;

	# Only the request that opens a transfer names the block.
	if ( rec$function_name != "Request Download" && rec$function_name != "Start Upload" )
		return;

	local detail = "";
	if ( rec?$block_type )
		detail = rec$block_type;
	if ( rec?$block_number )
		detail += " " + rec$block_number;
	if ( rec?$filename )
		detail += " (" + rec$filename + ")";

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "s7comm",
	    "program", rec$function_name, detail, "", "");
	}

const s7plus_categories: table[string] of string = {
	["Set Variable"]        = "write",
	["Set Multi Variables"] = "write",
	["Delete Object"]       = "program",
};

function ics_s7comm_plus(rec: S7COMM::S7COMM_PLUS)
	{
	if ( ! rec?$opcode_name || rec$opcode_name != "Request" || ! rec?$function_name ||
	     rec$function_name !in s7plus_categories || ! rec?$source_h || ! rec?$destination_h )
		return;

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "s7comm_plus",
	    s7plus_categories[rec$function_name], rec$function_name, "", "", "");
	}
@endif

# ================================================================== OPC UA ==

@ifdef ( ICSNPP_OPCUA_Binary::LOG_WRITE )
function ics_opcua_info(rec: OPCUA_Binary::Info_Log)
	{
	if ( rec?$msg_type && rec$msg_type == "OPN" &&
	     rec?$sec_policy_uri )
		opcua_policy[rec$uid] = rec$sec_policy_uri;
	}

function opcua_node(rec: OPCUA_Binary::Write): string
	{
	local ns = rec?$node_id_namespace_idx ? fmt("ns=%d;", rec$node_id_namespace_idx) : "";
	if ( rec?$node_id_string )
		return ns + "s=" + rec$node_id_string;
	if ( rec?$node_id_numeric )
		return ns + fmt("i=%d", rec$node_id_numeric);
	if ( rec?$node_id_guid )
		return ns + "g=" + rec$node_id_guid;
	return ns + "b=(opaque)";
	}

function ics_opcua_write(rec: OPCUA_Binary::Write)
	{
	if ( ! rec?$is_orig || ! rec$is_orig )
		return;

	local detail = opcua_node(rec);
	if ( rec?$attribute_id_str )
		detail += " " + rec$attribute_id_str;

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "opcua",
	    "write", "Write", detail, "", "");
	}

function ics_opcua_activate_session(rec: OPCUA_Binary::ActivateSession)
	{
	if ( ! rec?$is_orig || ! rec$is_orig ||
	     ! rec?$ext_obj_type_id_str )
		return;

	local token = rec$ext_obj_type_id_str;
	local detail = "";

	if ( token == "AnonymousIdentityToken" )
		detail = "anonymous";
	else if ( token == "UserNameIdentityToken" )
		detail = "user " + (rec?$ext_obj_user_name ? rec$ext_obj_user_name : "(none)");
	else if ( token == "X509IdentityToken" )
		detail = "certificate";
	else
		detail = token;

	if ( rec$uid in opcua_policy && /#None$/ in opcua_policy[rec$uid] )
		detail += ", security policy None";

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "opcua",
	    "auth", "ActivateSession", detail, "", "");
	}
@endif

# ================================================================ PROFINET ==

@ifdef ( PROFINET_IO_CM::LOG_PROFINET )
# PROFINET IO context management (DCE/RPC). Connect establishes an
# application relationship, in which a controller takes charge of a device;
# Write parameterises it and Control and Release manage the relationship.
# All are routine from the device's own IO controller.
const profinet_categories: table[string] of string = {
	["Connect"] = "config",
	["Write"]   = "config",
	["Control"] = "config",
	["Release"] = "config",
};

function ics_profinet(rec: PROFINET_IO_CM::Profinet_Header)
	{
	if ( ! rec?$packet_type || ! rec?$operation_num || ! rec?$source_h || ! rec?$destination_h )
		return;

	if ( rec$packet_type == "Request" && rec$operation_num in profinet_categories )
		ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "profinet_io_cm",
		    profinet_categories[rec$operation_num], rec$operation_num, "", "", "");
	else if ( rec$packet_type == "Reject" || rec$packet_type == "Fault" )
		ics(rec$ts, rec$uid, rec$id, rec$destination_h, rec$source_h, "profinet_io_cm",
		    "exception", rec$operation_num, "", "", rec$packet_type);
	}
@endif

# ================================================================== GE SRTP ==

@ifdef ( GE_SRTP::LOG_GENERAL_LOG )
const ge_srtp_categories: table[string] of string = {
	["Write system memory"]                = "write",
	["Write task memory"]                  = "write",
	["Write program block memory"]         = "write",
	["Toggle force system memory"]         = "write",
	["Programmer logon"]                   = "auth",
	["Change PLC CPU privilege level"]     = "auth",
	["Set control ID (CPU ID)"]            = "config",
	["Set PLC time/date"]                  = "config",
	["Clear fault table"]                  = "config",
	["Set PLC (run vs stop)"]              = "state_change",
	["Program store (upload from PLC)"]    = "program",
	["Program load (download to PLC)"]     = "program",
	["Return control program names"]       = "discovery",
};

function ics_ge_srtp(rec: GE_SRTP::general_log)
	{
	if ( ! rec?$srtp_type || rec$srtp_type != "Request" || ! rec?$service_request_code ||
	     rec$service_request_code !in ge_srtp_categories )
		return;

	local parts: vector of string = vector();
	if ( rec?$segment_selector )
		parts += rec$segment_selector;
	if ( rec?$memory_offset )
		parts += fmt("offset %d", rec$memory_offset);
	if ( rec?$data_length )
		parts += fmt("length %d", rec$data_length);

	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "ge_srtp",
	    ge_srtp_categories[rec$service_request_code], rec$service_request_code,
	    join_string_vec(parts, " "), "", "");
	}
@endif

# =============================================================== Omron FINS ==

@ifdef ( OMRON_FINS::LOG_GENERAL_LOG )
# Keyed by command code, as the names carry it: "Stop (0x0402)".
const omron_categories: table[string] of string = {
	["0102"] = "write",        # Memory Area Write
	["0103"] = "write",        # Memory Area Fill
	["0105"] = "write",        # Memory Area Transfer
	["2301"] = "write",        # Forced Set/Reset
	["2302"] = "write",        # Forced Set/Reset Cancel
	["0202"] = "config",       # Parameter Area Write
	["0203"] = "config",       # Parameter Area Clear
	["0221"] = "config",       # Data Link Table Write
	["0702"] = "config",       # Clock Write
	["2101"] = "config",       # Error Clear
	["2103"] = "config",       # Error Log Clear
	["2601"] = "config",       # Name Set
	["2602"] = "config",       # Name Delete
	["0301"] = "program",      # Program Area Protect
	["0302"] = "program",      # Program Area Protect Clear
	["0303"] = "program",      # Program Area Read
	["0304"] = "program",      # Program Area Write
	["0305"] = "program",      # Program Area Clear
	["2203"] = "program",      # Single File Write
	["2204"] = "program",      # Memory Card Format
	["2205"] = "program",      # File Delete
	["2206"] = "program",      # Volume Label Create/Delete
	["2207"] = "program",      # File Copy
	["2208"] = "program",      # File Name Change
	["220A"] = "program",      # Memory Area File Transfer
	["220B"] = "program",      # Parameter Area File Transfer
	["220C"] = "program",      # Program Area File Transfer
	["2211"] = "program",      # File Memory Write
	["0401"] = "state_change", # Run
	["0402"] = "state_change", # Stop
	["0403"] = "state_change", # Reset
	["0501"] = "discovery",    # Controller Data Read
	["0502"] = "discovery",    # Connection Data Read
	["2201"] = "discovery",    # File Name Read
	["0C01"] = "auth",         # Access Right Acquire
	["0C02"] = "auth",         # Access Right Forced Acquire
	["0801"] = "diagnostic",   # Loop Back Test
	["0803"] = "diagnostic",   # Broadcast Test Data Send
};

function ics_omron_fins(rec: OMRON_FINS::general_log)
	{
	if ( ! rec?$command_code || ! rec?$icf_data_type )
		return;

	local parts = split_string(rec$command_code, /\(0x/);
	if ( |parts| < 2 )
		return;
	local code = to_upper(sub(parts[|parts| - 1], /\).*$/, ""));
	local name = strip(parts[0]);

	if ( /^Command/ in rec$icf_data_type )
		{
		if ( code in omron_categories )
			ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "omron_fins",
			    omron_categories[code], name, "", "", "");
		return;
		}

	if ( rec?$response_code && rec$response_code != "" && /\(0x0000\)$/ !in rec$response_code )
		{
		local kind = /password/ in rec$response_code ? "auth_failure" : "exception";
		ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "omron_fins",
		    kind, name, "", "", rec$response_code);
		}
	}
@endif

# ================================================================= ROC Plus ==

@ifdef ( ROC_PLUS::LOG_ROC_PLUS_LOG )
# Emerson ROC Plus, keyed by opcode as the names carry it: "Login Request (017)".
const roc_categories: table[string] of string = {
	["011"] = "write",         # Write Configurable Opcode Point Data
	["166"] = "write",         # Set Single Point Parameters
	["181"] = "write",         # Write Parameters
	["008"] = "config",        # Set Realtime Clock
	["024"] = "config",        # Store And Forward
	["203"] = "program",       # General File Transfer
	["006"] = "discovery",     # System Config
	["050"] = "discovery",     # Request IO Point Position
};

function ics_roc_plus(rec: ROC_PLUS::roc_plus_log)
	{
	if ( ! rec?$packet_type || ! rec?$opcode )
		return;

	local m = match_pattern(rec$opcode, /\([0-9]{3}\)$/);
	if ( ! m$matched )
		return;
	local code = m$str[1:4];
	local name = strip(sub(rec$opcode, /\([0-9]{3}\)$/, ""));
	local unit = rec?$destination_unit ? cat(rec$destination_unit) : "";

	if ( rec$packet_type == "Request" && code in roc_categories )
		ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "roc_plus",
		    roc_categories[code], name, "", unit, "");
	else if ( rec$packet_type == "Response" && code == "255" && rec?$error_code )
		{
		local errs = join_string_vec(rec$error_code, ",");
		local kind = /Security/ in errs ? "auth_failure" : "exception";
		ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "roc_plus",
		    kind, name, "", "", errs);
		}
	}

function ics_roc_plus_login(rec: ROC_PLUS::roc_plus_login_log)
	{
	# Sign-ins only; logouts and session keys carry a different field.
	# The password is never copied.
	if ( ! rec?$operator_id || rec?$logout_string )
		return;

	local op = strip(gsub(hexstr_to_bytestring(rec$operator_id), /[^[:print:]]/, ""));
	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "roc_plus", "auth",
	    "Login Request", op != "" ? "operator " + op : "", "", "");
	}
@endif

# ================================================================== HART-IP ==

@ifdef ( HART_IP::LOG_GENERAL_LOG )
# HART commands carried over HART-IP to field instruments. Commands that
# write or set a value change how the instrument measures or reports.
const hart_categories: table[string] of string = {
	["Enter/Exit Fixed Current Mode"]    = "operate",
	["Perform Device Reset"]             = "state_change",
	["Perform Self-Test"]                = "diagnostic",
	["EEPROM Control"]                   = "config",
	["Reset Configuration Changed Flag"] = "config",
	["Read Unique Identifier"]           = "discovery",
	["Read Unique Identifier Tag"]       = "discovery",
	["Read Unique Identifier Long Tag"]  = "discovery",
};

function hart_command(rec_ts: time, uid: string, cid: conn_id, command: string)
	{
	local category = "";

	if ( command in hart_categories )
		category = hart_categories[command];
	else if ( /^(Write|Set|Trim) / in command )
		category = "config";
	else
		return;

	ics(rec_ts, uid, cid, cid$orig_h, cid$resp_h, "hart_ip", category, command, "", "", "");
	}

# Commands sent through a HART-IP server to a wired instrument.
function ics_hart_ip(rec: HART_IP::general_log)
	{
	if ( rec?$header_message_type_message_type &&
	     rec$header_message_type_message_type == "Request" &&
	     rec?$token_passing_pdu_command_number )
		hart_command(rec$ts, rec$uid, rec$id, rec$token_passing_pdu_command_number);
	}

# Commands addressed to the HART-IP device itself (Direct PDU). A request
# carries no response code.
function ics_hart_ip_direct(rec: HART_IP::direct_pdu_command_log)
	{
	if ( rec?$direct_pdu_command_command_number &&
	     ! rec?$direct_pdu_contents_response_response_code )
		hart_command(rec$ts, rec$uid, rec$id, rec$direct_pdu_command_command_number);
	}
@endif

# ===================================================================== BSAP ==

@ifdef ( Bsap::LOG_BSAP_IP_RDB )
# Bristol Standard Asynchronous Protocol (Emerson ControlWave and Bristol).
const bsap_ext_categories: table[string] of string = {
	["RESET SYSTEM"]           = "state_change",
	["DIAGNOSTICS RESET"]      = "diagnostic",
	["WRITE DATE AND TIME"]    = "config",
	["CHANGE LOCAL NODE ADDR"] = "config",
};

function bsap_rdb(ts: time, uid: string, cid: conn_id, func: string)
	{
	if ( /^WRITE_/ in func )
		ics(ts, uid, cid, cid$orig_h, cid$resp_h, "bsap", "write", func, "", "", "");
	}

function ics_bsap_ip_rdb(rec: Bsap::BSAP_IP_RDB)
	{
	if ( rec?$func_code )
		bsap_rdb(rec$ts, rec$uid, rec$id, rec$func_code);
	}

function ics_bsap_serial_rdb(rec: Bsap::BSAP_SERIAL_RDB)
	{
	if ( rec?$func_code )
		bsap_rdb(rec$ts, rec$uid, rec$id, rec$func_code);
	}

function ics_bsap_serial_rdb_ext(rec: Bsap::BSAP_SERIAL_RDB_EXT)
	{
	if ( ! rec?$extfun || rec$extfun !in bsap_ext_categories ||
	     ! rec?$source_h || ! rec?$destination_h )
		return;

	ics(rec$ts, rec$uid, rec$id, rec$source_h, rec$destination_h, "bsap",
	    bsap_ext_categories[rec$extfun], rec$extfun, "", "", "");
	}
@endif

# ================================================================== GENISYS ==

@ifdef ( GENISYS::GENISYS_LOG )
# GENISYS (Union Switch and Signal), used on railway signalling. Control
# Data selects outputs and Execute Controls carries them out.
const genisys_categories: table[string] of string = {
	["Execute Controls"]    = "operate",
	["Common Control Data"] = "operate",
};

function ics_genisys(rec: GENISYS::Message)
	{
	if ( ! rec?$header || rec$header !in genisys_categories )
		return;

	local unit = rec?$server ? cat(rec$server) : "";
	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "genisys",
	    genisys_categories[rec$header], rec$header, "", unit, "");
	}
@endif

# ===================================================== C37.118 synchrophasor ==

@ifdef ( SYNCHROPHASOR::LOG_SYNCHROPHASOR_COMMAND )
# Commands from a phasor data concentrator to a PMU. Turning data off blinds
# the grid operator to that PMU.
const synchrophasor_categories: table[string] of string = {
	["Data off"]   = "state_change",
	["Data on"]    = "config",
	["Send HDR"]   = "discovery",
	["Send CFG-1"] = "discovery",
	["Send CFG-2"] = "discovery",
	["Send CFG-3"] = "discovery",
};

function ics_synchrophasor_command(rec: SYNCHROPHASOR::Synchrophasor_Command)
	{
	if ( ! rec?$command || rec$command !in synchrophasor_categories )
		return;

	ics(rec$ts, rec$uid, rec$id, rec$id$orig_h, rec$id$resp_h, "synchrophasor",
	    synchrophasor_categories[rec$command], rec$command, "", "", "");
	}
@endif

# ================================================================ Dispatch ==

# Records are taken from the global log policy hook rather than from each
# stream's log event: the hook runs once for every write, before any filter,
# and while the record still holds what is written. (Zeek's Modbus analyser,
# for one, clears the exception field straight after writing.)
hook Log::log_stream_policy(rec: any, id: Log::ID) &priority=10
	{
	if ( id == Modbus::LOG )
		ics_modbus(rec as Modbus::Info);
	if ( id == DNP3::LOG )
		ics_dnp3(rec as DNP3::Info);
	if ( id == MQTT::CONNECT_LOG )
		ics_mqtt_connect(rec as MQTT::ConnectInfo);
@ifdef ( Modbus_Extended::LOG_DETAILED )
	if ( id == Modbus_Extended::LOG_DETAILED )
		ics_modbus_detailed(rec as Modbus_Extended::Modbus_Detailed);
	if ( id == Modbus_Extended::LOG_READ_WRITE_MULTIPLE_REGISTERS )
		ics_modbus_rwmr(rec as Modbus_Extended::Read_Write_Multiple_Registers);
@endif
@ifdef ( DNP3_Extended::LOG_CONTROL )
	if ( id == DNP3_Extended::LOG_CONTROL )
		ics_dnp3_control(rec as DNP3_Extended::Control);
@endif
@ifdef ( Bacnet::LOG_BACNET )
	if ( id == Bacnet::LOG_BACNET )
		ics_bacnet(rec as Bacnet::BACnet_Header);
	if ( id == Bacnet::LOG_BACNET_PROPERTY )
		ics_bacnet_property(rec as Bacnet::BACnet_Property);
	if ( id == Bacnet::LOG_BACNET_DEVICE_CONTROL )
		ics_bacnet_device_control(rec as Bacnet::BACnet_Device_Control);
@endif
@ifdef ( ENIP::LOG_ENIP )
	if ( id == ENIP::LOG_ENIP )
		ics_enip(rec as ENIP::ENIP_Header);
	if ( id == ENIP::LOG_CIP )
		ics_cip(rec as ENIP::CIP_Header);
@endif
@ifdef ( S7COMM::LOG_S7COMM )
	if ( id == S7COMM::LOG_S7COMM )
		ics_s7comm(rec as S7COMM::S7COMM);
	if ( id == S7COMM::LOG_S7COMM_UPLOAD_DOWNLOAD )
		ics_s7comm_transfer(rec as S7COMM::S7COMM_UPLOAD_DOWNLOAD);
	if ( id == S7COMM::LOG_S7COMM_PLUS )
		ics_s7comm_plus(rec as S7COMM::S7COMM_PLUS);
@endif
@ifdef ( ICSNPP_OPCUA_Binary::LOG_WRITE )
	if ( id == ICSNPP_OPCUA_Binary::LOG )
		ics_opcua_info(rec as OPCUA_Binary::Info_Log);
	if ( id == ICSNPP_OPCUA_Binary::LOG_WRITE )
		ics_opcua_write(rec as OPCUA_Binary::Write);
	if ( id == ICSNPP_OPCUA_Binary::LOG_ACTIVATE_SESSION )
		ics_opcua_activate_session(rec as OPCUA_Binary::ActivateSession);
@endif
@ifdef ( PROFINET_IO_CM::LOG_PROFINET )
	if ( id == PROFINET_IO_CM::LOG_PROFINET )
		ics_profinet(rec as PROFINET_IO_CM::Profinet_Header);
@endif
@ifdef ( GE_SRTP::LOG_GENERAL_LOG )
	if ( id == GE_SRTP::LOG_GENERAL_LOG )
		ics_ge_srtp(rec as GE_SRTP::general_log);
@endif
@ifdef ( OMRON_FINS::LOG_GENERAL_LOG )
	if ( id == OMRON_FINS::LOG_GENERAL_LOG )
		ics_omron_fins(rec as OMRON_FINS::general_log);
@endif
@ifdef ( ROC_PLUS::LOG_ROC_PLUS_LOG )
	if ( id == ROC_PLUS::LOG_ROC_PLUS_LOG )
		ics_roc_plus(rec as ROC_PLUS::roc_plus_log);
	if ( id == ROC_PLUS::LOG_ROC_PLUS_LOGIN_LOG )
		ics_roc_plus_login(rec as ROC_PLUS::roc_plus_login_log);
@endif
@ifdef ( HART_IP::LOG_GENERAL_LOG )
	if ( id == HART_IP::LOG_GENERAL_LOG )
		ics_hart_ip(rec as HART_IP::general_log);
	if ( id == HART_IP::LOG_DIRECT_PDU_COMMAND_LOG )
		ics_hart_ip_direct(rec as HART_IP::direct_pdu_command_log);
@endif
@ifdef ( Bsap::LOG_BSAP_IP_RDB )
	if ( id == Bsap::LOG_BSAP_IP_RDB )
		ics_bsap_ip_rdb(rec as Bsap::BSAP_IP_RDB);
	if ( id == Bsap::LOG_BSAP_SERIAL_RDB )
		ics_bsap_serial_rdb(rec as Bsap::BSAP_SERIAL_RDB);
	if ( id == Bsap::LOG_BSAP_SERIAL_RDB_EXT )
		ics_bsap_serial_rdb_ext(rec as Bsap::BSAP_SERIAL_RDB_EXT);
@endif
@ifdef ( GENISYS::GENISYS_LOG )
	if ( id == GENISYS::GENISYS_LOG )
		ics_genisys(rec as GENISYS::Message);
@endif
@ifdef ( SYNCHROPHASOR::LOG_SYNCHROPHASOR_COMMAND )
	if ( id == SYNCHROPHASOR::LOG_SYNCHROPHASOR_COMMAND )
		ics_synchrophasor_command(rec as SYNCHROPHASOR::Synchrophasor_Command);
@endif
	}

# ============================================================== Log streams ==

event zeek_init() &priority=5
	{
	Log::create_stream(ICS_LOG, Log::Stream($columns=ICSInfo, $ev=log_ics,
	                                        $path="ics_wazuh", $policy=ics_log_policy));
	}
