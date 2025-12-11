# Discovery Module
# Copyright (C) 2025  [Tu Nombre/Usuario]
# This program is free software under the GNU GPLv3. See LICENSE for details.

import requests
from bs4 import BeautifulSoup

def get_tech_stack(url, proxies=None):
    """
    Identifica tecnologías basándose en cabeceras y contenido HTML.
    """
    tech = set()
    try:
        response = requests.get(url, timeout=5, verify=False, proxies=proxies)
        headers = response.headers
        
        # Verificar cabeceras
        if 'Server' in headers:
            tech.add(f"Servidor: {headers['Server']}")
        if 'X-Powered-By' in headers:
            tech.add(f"PoweredBy: {headers['X-Powered-By']}")
        if 'Via' in headers:
            tech.add(f"Via: {headers['Via']}")
            
        # Verificar contenido HTML
        soup = BeautifulSoup(response.text, 'html.parser')
        meta_gen = soup.find('meta', attrs={'name': 'generator'})
        if meta_gen and meta_gen.get('content'):
            tech.add(f"Generador: {meta_gen['content']}")
            
        # Firmas simples
        text = response.text.lower()
        if 'wordpress' in text or '/wp-content/' in text:
            tech.add("CMS: WordPress")
        if 'drupal' in text:
            tech.add("CMS: Drupal")
        if 'joomla' in text:
            tech.add("CMS: Joomla")
        if 'django' in text:
             tech.add("Framework: Django")
        if 'laravel' in text:
            tech.add("Framework: Laravel")
            
    except:
        pass
        
    return list(tech)

def scan_endpoints(url, proxies=None):
    """
    Realiza fuzzing de endpoints sensibles comunes.
    """
    interesting_endpoints = [
        "/.env",
        "/.git/HEAD",
        "/admin",
        "/login",
        "/dashboard",
        "/api/docs",
        "/actuator/health",
        "/config.js",
        "/sitemap.xml",
        "/robots.txt"
    ]
    
    found = []
    
    for endp in interesting_endpoints:
        target = f"{url.rstrip('/')}{endp}"
        try:
            r = requests.get(target, timeout=3, verify=False, allow_redirects=False, proxies=proxies)
            if r.status_code == 200:
                found.append(f"Encontrado {endp} (200 OK)")
            elif r.status_code in [301, 302, 307]:
                found.append(f"Redirección {endp} -> {r.headers.get('Location')}")
            elif r.status_code == 403:
                found.append(f"Prohibido {endp} (403) - Potencial Control de Acceso")
        except:
            pass
            
    return found
