# Report Module
# Copyright (C) 2025  [Tu Nombre/Usuario]
# This program is free software under the GNU GPLv3. See LICENSE for details.

import os

def calculate_score(target):
    """
    Calcula una puntuación de prioridad (0-10) basada en los hallazgos.
    """
    score = 0
    
    # 1. Valor del Stack Tecnológico
    for t in target['tech']:
        if "CMS" in t or "Framework" in t:
            score += 1 # CMS/Frameworks conocidos a menudo tienen CVEs
            
    # 2. Hallazgos de Exposición
    for exp in target['exposure']:
        if "200 OK" in exp:
            if ".env" in exp or "admin" in exp:
                score += 3
            else:
                score += 1
                
    # 3. Vulnerabilidades del Escáner
    for v in target['vulns']:
        if "CRÍTICO" in v or "CRITICAL" in v:
            score += 10
        if "ALTO" in v or "HIGH" in v:
            score += 5
        if "Falta" in v or "Missing" in v:
            score += 0.5 # Impacto bajo pero suma
            
    return min(score, 10) # Tope en 10

def generate_markdown_report(findings, output_file):
    """
    Genera el reporte en markdown.
    """
    # Ordenar hallazgos por puntuación descendente
    sorted_findings = sorted(findings, key=lambda x: x['score'], reverse=True)
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("# Reporte de ScopeHunter\n\n")
        f.write("> **Análisis de Candidatos Hall of Fame**\n\n")
        
        if not sorted_findings:
            f.write("### ⚠️ No se encontraron resultados\n\n")
            f.write("No se detectaron subdominios activos o servicios web accesibles.\n")
            f.write("- Revisa que el dominio sea correcto.\n")
            f.write("- Puede que el firewall haya bloqueado las peticiones.\n")
            return

        f.write("| Rango | Objetivo | Puntuación | Mayor Riesgo |\n")
        f.write("|-------|----------|------------|--------------|\n")
        
        for idx, item in enumerate(sorted_findings[:10]): # Resumen Top 10
            top_risk = "N/A"
            if item['vulns']:
                top_risk = item['vulns'][0]
            elif item['exposure']:
                top_risk = item['exposure'][0]
                
            f.write(f"| {idx+1} | {item['url']} | {item['score']} | {top_risk} |\n")
            
        f.write("\n---\n\n")
        f.write("## Hallazgos Detallados\n\n")
        
        for item in sorted_findings:
            if item['score'] == 0:
                continue # ¿Saltar los poco interesantes?
                
            f.write(f"### Objetivo: {item['url']}\n")
            f.write(f"**Dominio**: {item['domain']} | **Puntuación**: {item['score']}/10\n\n")
            
            if item['tech']:
                f.write("**Stack Tecnológico**:\n")
                for t in item['tech']:
                    f.write(f"- {t}\n")
                f.write("\n")
                
            if item['exposure']:
                f.write("**Endpoints Interesantes (Descubrimiento)**:\n")
                for e in item['exposure']:
                    f.write(f"- {e}\n")
                f.write("\n")
                
            if item['vulns']:
                f.write("**Vulnerabilidades y Problemas**:\n")
                for v in item['vulns']:
                    if "CRÍTICO" in v or "ALTO" in v:
                        f.write(f"- 🔴 **{v}**\n")
                    else:
                        f.write(f"- 🟠 {v}\n")
                f.write("\n")
                
            f.write("---\n")
