# Vezha

Vezha is a comprehensive cloud-based monitoring and management platform that connects customer infrastructure through lightweight agents, enabling real-time telemetry, control, and automation. Agents collect and stream detailed system metrics—such as uptime, CPU, RAM, storage, network, and I/O performance—to the central service via gRPC, while also executing remote commands like service management and container operations. The Customer API orchestrates secure communication between agents, the dashboard, and external systems, handling licensing, alerting, incident tracking, and payment operations with integrations for monitoring tools like Zabbix and Prometheus. The Customer Dashboard provides interactive visualizations, KPI analytics, and full lifecycle management of accounts, alerts, incidents, and billing, while the Admin CRM supports centralized oversight and customer relationship management.

## Features

### Agent (customer-side daemon / service)

#### Generate unique server ID

#### Register in Customer API

#### Collect system metrics
 - server uptime
 - cpu
   - load total
   - load per core
 - ram
   - load
   - free
 - storage (per mount point / disk)
   - load
   - free
 - network
   - load generic in/out
   - load per interface in/out
 - io wait
#### Execute service commands
 - self-upgrade
 - services (daemons)
   - list
   - start
   - stop
   - restart
   - status
   - logs
 - tasks (running processes)
   - list
   - view consumed resources (CPU, RAM, network)
   - view stdout/stderr (if possible)
 - containers (docker)
   - list
   - view consumed resources (CPU, RAM, network)
     - restart
 - remote control (one-time-ssh)
### Customer API:
 - REST API
 - gRPC API
    - channel with Agent
    - streaming channel with Dashboard
 - functions
   - entities
      - profile
      - account
      - subaccount
      - instance
      - orders
      - payments
      - alert-settings
      - alerts
      - incidents
   - services
      - licensing
      - alerts
      - incidents
      - invoices / payments
      - billing
      - reports
        - channels
          - social
          - SMS
          - email
          - callback
          - phone call
      - availability
      - passthrough
        - zabbix
        - prometheus
### Dashboard:
 - Customer onboarding
 - Customer Dashboard:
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
   - support chat
 ### Admin CRM:
   - manage customers
   - sales management
   - kpi analytics
   - billing
   - reports
   - Customer support
