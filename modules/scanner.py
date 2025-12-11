# Scanner Module
# Copyright (C) 2025  [Tu Nombre/Usuario]
# This program is free software under the GNU GPLv3. See LICENSE for details.

import requests

def check_security_headers(url, proxies=None):
    """
    Verifica cabeceras de seguridad faltantes o mal configuradas.
    """
    issues = []
    try:
        r = requests.get(url, timeout=5, verify=False, proxies=proxies)
        h = r.headers
        
        needed = {
            'Content-Security-Policy': 'Falta CSP',
            'X-Frame-Options': 'Falta X-Frame-Options (Riesgo de Clickjacking)',
            'Strict-Transport-Security': 'Falta HSTS',
            'X-Content-Type-Options': 'Falta X-Content-Type-Options'
        }
        
        for header, msg in needed.items():
            if header not in h:
                issues.append(msg)
                
        # Verificar comodín CORS
        if 'Access-Control-Allow-Origin' in h:
            if h['Access-Control-Allow-Origin'] == '*':
                issues.append("CORS Wildcard (*) detectado")
                
    except:
        pass
        
    return issues

def check_exposure(url, proxies=None):
    """
    Busca exposiciones de alto riesgo como contenido válido de .env o config .git.
    """
    vulns = []
    
    # Verificar .env específicamente por secretos
    target_env = f"{url.rstrip('/')}/.env"
    try:
        r = requests.get(target_env, timeout=4, verify=False, proxies=proxies)
        if r.status_code == 200 and "APP_KEY=" in r.text:
            vulns.append("CRÍTICO: Archivo .env expuesto con APP_KEY")
        elif r.status_code == 200 and "DB_PASSWORD=" in r.text:
            vulns.append("CRÍTICO: Archivo .env expuesto con credenciales de BD")
    except:
        pass
        
    # Verificar .git
    target_git = f"{url.rstrip('/')}/.git/config"
    try:
        r = requests.get(target_git, timeout=4, verify=False, proxies=proxies)
        if r.status_code == 200 and "[core]" in r.text:
            vulns.append("ALTO: .git/config expuesto")
    except:
        pass
        
    return vulns
