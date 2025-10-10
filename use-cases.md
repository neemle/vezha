
```
Vezha:
	agent:
		get settings from from service
		stream snapshots to service
         - server uptime
		 - cpu load
		 - cpu per core load
		 - ram load
		 - storage load
		 - network in/out load
		 - network per interface load
		 - iowait
		 
		execute service commands:
		 - self-upgrade
		 - list service
		 - list tasks
		 - stop service
		 - start service
		 - logs view
		 - docker container stats
		 - http ssh in window
	service:
		- communication:
			- service->dashboard: REST (api) + WS (streams from agent)
			- service->agent: gRPC
		- validate client license
		- collect stats
		- alerts (setup/check)
		- incudents
		- availability check (http), socket
		- reports
			channels: social, SMS, email, callback, phone call
		- payments
		- entities: profile, account, subaccount, instance, orders, payments, alert-settings, alerts, incidents, reports
		- passthrough zabbix + prometeus
  	 dashboard:
		- graphics, kpi
	 	- manage profile
		- manage account
		- manage subaccount
		- manage instances
		- manage alert settings
		- manage alerts, 
		- manage incidents,
		- manage invoices / payments
		- manage reports
```
