# ScopeHunter - Bug Bounty Reconnaissance & Triage Tool
# Copyright (C) 2025  [Tu Nombre/Usuario]
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import argparse
import sys
import os
from colorama import init, Fore, Style
from modules import recon, discovery, scanner, report

# Inicializar colorama
init(autoreset=True)

def print_banner():
    print(Fore.CYAN + Style.BRIGHT + r"""
   _____                     _   _             _            
  / ____|                   | | | |           | |           
 | (___   ___ ___  _ __   ___| |_| |_   _ _ __ | |_ ___ _ __ 
  \___ \ / __/ _ \| '_ \ / _ \  _  | | | | '_ \| __/ _ \ '__|
  ____) | (_| (_) | |_) |  __/ | | | |_| | | | | ||  __/ |   
 |_____/ \___\___/| .__/ \___|_| |_|\__,_|_| |_|\__\___|_|   
                  | |                                        
                  |_|    v1.0 - Edición Hall of Fame
    """)
    print(Fore.YELLOW + "  [*] Reconocimiento y Triaje Automatizado para Bug Bounty")
    print(Fore.YELLOW + "  [*] ¡Usar solo en objetivos autorizados!\n")

def main():
    print_banner()
    
    parser = argparse.ArgumentParser(description="ScopeHunter - Herramienta de Reconocimiento y Triaje")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-t", "--target", help="Dominio objetivo único (ej. ejemplo.com)")
    group.add_argument("-l", "--list", help="Archivo con lista de dominios")
    
    parser.add_argument("-o", "--output", help="Archivo de reporte de salida (por defecto: report.md)", default="report.md")
    parser.add_argument("-p", "--proxy", help="URL del Proxy (ej. http://127.0.0.1:8080)", default=None)
    
    args = parser.parse_args()
    
    proxies = None
    if args.proxy:
        proxies = {
            "http": args.proxy,
            "https": args.proxy
        }
        print(Fore.YELLOW + f"[*] Usando Proxy: {args.proxy}")
    
    targets = []
    
    def clean_domain(d):
        d = d.replace("https://", "").replace("http://", "")
        if "/" in d:
            d = d.split("/")[0]
        return d
        
    if args.target:
        targets.append(clean_domain(args.target))
    elif args.list:
        if os.path.exists(args.list):
            with open(args.list, 'r') as f:
                targets = [clean_domain(line.strip()) for line in f if line.strip()]
        else:
            print(Fore.RED + f"[!] Error: Archivo de lista '{args.list}' no encontrado.")
            sys.exit(1)
            
    all_findings = []
    
    print(Fore.GREEN + f"[+] Cargados {len(targets)} objetivo(s) para análisis.\n")
    
    for domain in targets:
        print(Fore.BLUE + Style.BRIGHT + f"[*] Iniciando análisis para: {domain}")
        
        # 1. Reconocimiento (Subdominios y Chequeo de Vida)
        print(Fore.WHITE + "  [-] Enumerando subdominios vía crt.sh...")
        subdomains = recon.get_subdomains_crtsh(domain)
        print(Fore.WHITE + f"  [-] Encontrados {len(subdomains)} subdominios únicos.")
        
        print(Fore.WHITE + "  [-] Verificando servicios web activos...")
        alive_hosts = recon.check_alive(subdomains, proxies=proxies)
        print(Fore.WHITE + f"  [-] Identificados {len(alive_hosts)} hosts activos.")
        
        for url in alive_hosts:
            target_data = {
                "url": url,
                "domain": domain,
                "exposure": [],
                "vulns": [],
                "tech": []
            }
            
            print(Fore.MAGENTA + f"    [>] Escaneando {url}...")
            
            # 2. Descubrimiento (Endpoints y Tecnología)
            print(Fore.WHITE + "      - Perfilando stack tecnológico...", end='\r')
            tech = discovery.get_tech_stack(url, proxies=proxies)
            target_data["tech"] = tech
            
            print(Fore.WHITE + "      - Fuzzing de endpoints comunes...   ", end='\r')
            endpoints = discovery.scan_endpoints(url, proxies=proxies)
            target_data["exposure"].extend(endpoints)
            
            # 3. Escaneo (Vulnerabilidades Ligeras)
            print(Fore.WHITE + "      - Verificando cabeceras de seguridad...  ", end='\r')
            headers_issues = scanner.check_security_headers(url, proxies=proxies)
            target_data["vulns"].extend(headers_issues)
            
            print(Fore.WHITE + "      - Buscando secretos expuestos...", end='\r')
            secrets = scanner.check_exposure(url, proxies=proxies)
            target_data["vulns"].extend(secrets)
            
            # Puntuar resultados
            score = report.calculate_score(target_data)
            target_data["score"] = score
            
            all_findings.append(target_data)
            
            if score > 5:
                print(Fore.RED + f"      [!] ¡Objetivo de ALTO INTERÉS! Puntuación: {score}/10")
            
        print("") # Nueva línea entre dominios

    # 4. Reporte
    if not all_findings:
        print(Fore.RED + "\n[!] No se encontraron objetivos activos o vulnerables.")
        print(Fore.YELLOW + "    - Verifica tu conexión a internet.")
        print(Fore.YELLOW + "    - Si usas Proxy/VPN, asegúrate de que funciona.")
        print(Fore.YELLOW + "    - El dominio podría no tener subdominios públicos.")
    
    print(Fore.CYAN + "\n[*] Generando Reporte 'Hall of Fame'...")
    report.generate_markdown_report(all_findings, args.output)
    print(Fore.GREEN + f"[+] ¡Hecho! Reporte guardado en {args.output}")

if __name__ == "__main__":
    main()
