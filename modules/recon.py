# System Files
# Copyright (C) 2025  [Tu Nombre/Usuario]
# This program is free software under the GNU GPLv3. See LICENSE for details.

import requests
import json
from concurrent.futures import ThreadPoolExecutor

def get_subdomains_crtsh(domain):
    """
    Obtiene subdominios desde crt.sh
    """
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    
    try:
        response = requests.get(url, timeout=20)
        if response.status_code == 200:
            data = response.json()
            for entry in data:
                name_value = entry['name_value']
                # crt.sh puede devolver múltiples dominios en una cadena separados por nuevas líneas
                for sub in name_value.split('\n'):
                    if not sub.startswith('*'): # Eliminar comodines
                        subdomains.add(sub)
    except Exception as e:
        print(f"    [!] Error obteniendo subdominios de crt.sh: {e}")
        
    # Añadir también el dominio raíz
    subdomains.add(domain)
    return list(subdomains)

def check_alive(subdomains, proxies=None):
    """
    Verifica qué subdominios están activos en puertos HTTP/HTTPS.
    """
    alive_hosts = []
    
    def check_url(sub):
        # Priorizamos HTTPS, luego HTTP.
        protocols = ['https://', 'http://']
        found = None
        
        for proto in protocols:
            url = f"{proto}{sub}"
            try:
                # Timeout corto para velocidad
                r = requests.get(url, timeout=3, allow_redirects=True, proxies=proxies, verify=False)
                if r.status_code < 500: 
                    # Consideramos que si conecta, está vivo.
                    return url
            except:
                continue
        return None

    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(check_url, subdomains)
        
    for res in results:
        if res:
            alive_hosts.append(res)
            
    return list(set(alive_hosts))
