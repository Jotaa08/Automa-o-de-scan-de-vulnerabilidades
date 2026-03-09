import nmap
import json
from datetime import datetime

def run_network_audit(target):
    nm = nmap.PortScanner()
    print(f"[*] Iniciando Auditoria em: {target}")

    nm.scan(target, arguments='-sV -T4')
    
    audit_results = {
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "hosts": []
    }

    for host in nm.all_hosts():
        host_data = {
            "ip": host,
            "status": nm[host].state(),
            "services": []
        }
  
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in ports:
                service = nm[host][proto][port]
                host_data["services"].append({
                    "port": port,
                    "name": service['name'],
                    "product": service['product'],
                    "version": service['version'],
                    "state": service['state']
                })
        
        audit_results["hosts"].append(host_data)

    filename = f"audit_report_{target.replace('/', '_')}.json"
    with open(filename, "w") as f:
        json.dump(audit_results, f, indent=4)
    
    print(f"[+] Auditoria concluída! Relatório salvo em: {filename}")

if __name__ == "__main__":
    target_input = input("Digite o IP ou CIDR para auditoria (ex: 192.168.1.1): ")
    run_network_audit(target_input)