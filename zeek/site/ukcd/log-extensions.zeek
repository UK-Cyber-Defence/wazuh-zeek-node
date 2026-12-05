##! Adds ``_path``, ``_sensor`` and (when set) ``_client`` to every log record.
##!
##! ``_path`` names the log (conn, dns, notice and so on), so a record can be
##! identified once it has left its file, for example in Graylog.

@load ./main

module UKCD;

export {
	type LogExtension: record {
		## The log the record was written to.
		path:   string &log;
		## The sensor that wrote the record.
		sensor: string &log;
		## The client short code, when configured.
		client: string &log &optional;
	};
}

function add_log_extension(path: string): LogExtension
	{
	local ext = LogExtension($path=path, $sensor=sensor_name);

	if ( client != "" )
		ext$client = client;

	return ext;
	}

redef Log::default_ext_func = add_log_extension;
redef Log::default_ext_prefix = "_";
