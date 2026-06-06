"""
Orquestador Maestro del Bug Bounty Agent.
Coordina todos los agentes y maneja el flujo de fases.
"""

import asyncio
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Callable
from dataclasses import dataclass, field, asdict
from loguru import logger

from agents import (
    ReconAgent, ReconResult,
    IntelligentCrawler, CrawlResult,
    JSAnalyzerAgent, JSFinding,
    BusinessLogicAgent, Hypothesis
)


@dataclass
class SessionContext:
    """Contexto acumulado de una sesión"""
    program_name: str
    target: str
    scope: List[str]
    start_time: datetime = field(default_factory=datetime.now)
    
    # Resultados de cada fase
    recon_result: Optional[ReconResult] = None
    crawl_result: Optional[CrawlResult] = None
    js_findings: List[JSFinding] = field(default_factory=list)
    hypotheses: List[Hypothesis] = field(default_factory=list)
    
    # Metadata
    phase_status: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


class BugBountyOrchestrator:
    """
    Orquestador principal que coordina todos los agentes.
    Implementa el flujo de fases: recon → crawl → js_analysis → logic_hunt → reporting
    """
    
    PHASES = [
        "recon",
        "crawl",
        "js_analysis",
        "logic_hunt",
        "reporting"
    ]
    
    def __init__(
        self,
        target: str,
        scope: List[str],
        program_name: str,
        config: Dict[str, Any],
        telegram_callback: Optional[Callable] = None,
        approval_callback: Optional[Callable] = None
    ):
        self.logger = logger.bind(orchestrator="main")
        self.target = target
        self.scope = scope
        self.program_name = program_name
        self.config = config
        
        # Callbacks para notificaciones
        self.telegram_callback = telegram_callback
        self.approval_callback = approval_callback
        
        # Contexto de sesión
        self.context = SessionContext(
            program_name=program_name,
            target=target,
            scope=scope
        )
        
        # Configuración
        self.ollama_model = config.get("model", "qwen2.5:32b")
        self.require_approval = config.get("require_approval", True)
        self.use_wsl = config.get("use_wsl", True)
        self.wsl_distro = config.get("wsl_distro", "Ubuntu")
        
        # Inicializar agentes
        self.recon_agent = ReconAgent(
            use_wsl=self.use_wsl,
            wsl_distro=self.wsl_distro,
            shodan_api_key=config.get("shodan_api_key")
        )
        
        self.crawler = IntelligentCrawler(
            ollama_model=self.ollama_model,
            max_depth=config.get("max_depth", 3),
            max_pages=config.get("max_pages", 50)
        )
        
        self.js_analyzer = JSAnalyzerAgent(
            ollama_model=self.ollama_model,
            max_files=config.get("max_js_files", 50)
        )
        
        self.logic_agent = BusinessLogicAgent(
            ollama_model=self.ollama_model,
            max_hypotheses=config.get("max_hypotheses", 20)
        )
    
    async def run(self) -> SessionContext:
        """
        Ejecuta el flujo completo de fases.
        """
        self.logger.info(
            f"Iniciando sesión: {self.program_name} → {self.target}"
        )
        
        await self._notify(
            f"🚀 *Iniciando agente*\n"
            f"Programa: `{self.program_name}`\n"
            f"Target: `{self.target}`\n"
            f"Fases: {len(self.PHASES)}"
        )
        
        for phase in self.PHASES:
            self.logger.info(f"[FASE] {phase.upper()}")
            self.context.phase_status[phase] = "running"
            
            try:
                await self._run_phase(phase)
                self.context.phase_status[phase] = "completed"
                
                # Notificar completitud
                await self._notify_phase_complete(phase)
                
                # Pedir aprobación si está configurado
                if self.require_approval and phase != "reporting":
                    approved = await self._wait_for_approval(phase)
                    if not approved:
                        await self._notify("⏸️ Agente pausado por el usuario.")
                        self.context.phase_status[phase] = "paused"
                        return self.context
                        
            except Exception as e:
                self.logger.error(f"Error en fase {phase}: {e}")
                self.context.phase_status[phase] = "error"
                self.context.errors.append(f"{phase}: {str(e)}")
                await self._notify(f"❌ Error en fase `{phase}`: {str(e)[:200]}")
        
        # Generar reporte final
        await self._generate_report()
        
        await self._notify("🏁 *Sesión completada*. Reporte generado.")
        
        return self.context
    
    async def _run_phase(self, phase: str):
        """Ejecuta una fase específica"""
        
        if phase == "recon":
            await self._phase_recon()
        elif phase == "crawl":
            await self._phase_crawl()
        elif phase == "js_analysis":
            await self._phase_js_analysis()
        elif phase == "logic_hunt":
            await self._phase_logic_hunt()
        elif phase == "reporting":
            await self._phase_reporting()
    
    async def _phase_recon(self):
        """Fase de reconocimiento"""
        result = await self.recon_agent.run(self.target, self.scope)
        self.context.recon_result = result
        
        self.logger.info(
            f"Recon: {result.metadata.get('alive_hosts', 0)} hosts vivos, "
            f"{result.metadata.get('js_files_found', 0)} archivos JS"
        )
    
    async def _phase_crawl(self):
        """Fase de crawling inteligente"""
        # Crawl del target principal y subdominios vivos
        urls_to_crawl = [self.target]
        
        if self.context.recon_result:
            urls_to_crawl.extend(
                self.context.recon_result.alive_hosts[:5]  # Limitar
            )
        
        all_endpoints = []
        all_js_files = []
        app_models = []
        
        for url in urls_to_crawl[:3]:  # Limitar por tiempo
            try:
                result = await self.crawler.crawl(url)
                all_endpoints.extend(result.endpoints)
                all_js_files.extend(result.js_files)
                if result.app_model:
                    app_models.append(result.app_model)
            except Exception as e:
                self.logger.warning(f"Error crawling {url}: {e}")
        
        # Combinar resultados
        self.context.crawl_result = CrawlResult(
            base_url=self.target,
            endpoints=list({e.url: e for e in all_endpoints}.values()),  # Dedup
            js_files=list(set(all_js_files)),
            app_model="\n\n".join(app_models) if app_models else ""
        )
    
    async def _phase_js_analysis(self):
        """Fase de análisis de JavaScript"""
        js_files = []
        
        if self.context.crawl_result:
            js_files = self.context.crawl_result.js_files
        
        if self.context.recon_result:
            js_files.extend(self.context.recon_result.js_files)
        
        js_files = list(set(js_files))  # Dedup
        
        if js_files:
            findings = await self.js_analyzer.analyze(self.target, js_files)
            self.context.js_findings = findings
        
        self.logger.info(f"JS Analysis: {len(self.context.js_findings)} hallazgos")
    
    async def _phase_logic_hunt(self):
        """Fase de hunting de lógica de negocio"""
        if not self.context.crawl_result:
            self.logger.warning("No hay resultados de crawl para analizar")
            return
        
        # Preparar endpoints para el agente
        endpoints_data = []
        for ep in self.context.crawl_result.endpoints:
            endpoints_data.append({
                "url": ep.url,
                "method": ep.method,
                "parameters": ep.parameters,
                "forms": ep.forms
            })
        
        hypotheses = await self.logic_agent.analyze_endpoints(
            endpoints_data,
            self.context.crawl_result.app_model or ""
        )
        
        self.context.hypotheses = hypotheses
        
        self.logger.info(f"Logic Hunt: {len(hypotheses)} hipótesis generadas")
    
    async def _phase_reporting(self):
        """Genera reporte final"""
        await self._generate_report()
    
    async def _generate_report(self):
        """Genera reporte en markdown y JSON"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        report_dir = f"reports/{self.program_name}_{timestamp}"
        os.makedirs(report_dir, exist_ok=True)
        
        # Reporte JSON completo
        json_path = f"{report_dir}/session_data.json"
        with open(json_path, 'w', encoding='utf-8') as f:
            # Convertir dataclasses a dict
            data = {
                "program": self.program_name,
                "target": self.target,
                "timestamp": timestamp,
                "recon": self._recon_to_dict(self.context.recon_result),
                "crawl": self._crawl_to_dict(self.context.crawl_result),
                "js_findings": [self._js_finding_to_dict(f) for f in self.context.js_findings],
                "hypotheses": [self._hypothesis_to_dict(h) for h in self.context.hypotheses[:10]],
                "errors": self.context.errors
            }
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        # Reporte Markdown resumen
        md_path = f"{report_dir}/report.md"
        with open(md_path, 'w', encoding='utf-8') as f:
            f.write(self._generate_markdown_report())
        
        self.logger.info(f"Reportes guardados en {report_dir}")
        return report_dir
    
    def _generate_markdown_report(self) -> str:
        """Genera reporte en formato markdown"""
        lines = [
            f"# Bug Bounty Report: {self.program_name}",
            f"",
            f"**Target:** `{self.target}`  ",
            f"**Fecha:** {datetime.now().strftime('%Y-%m-%d %H:%M')}  ",
            f"**Scope:** {', '.join(self.scope)}  ",
            f"",
            f"---",
            f"",
            f"## Resumen Ejecutivo",
            f"",
            f"- **Hosts vivos:** {len(self.context.recon_result.alive_hosts) if self.context.recon_result else 0}",
            f"- **Endpoints descubiertos:** {len(self.context.crawl_result.endpoints) if self.context.crawl_result else 0}",
            f"- **Archivos JS analizados:** {len(set(self.context.crawl_result.js_files)) if self.context.crawl_result else 0}",
            f"- **Hallazgos JS:** {len(self.context.js_findings)}",
            f"- **Hipótesis generadas:** {len(self.context.hypotheses)}",
            f"",
            f"---",
            f"",
            f"## Top Hipótesis de Ataque",
            f""
        ]
        
        for i, h in enumerate(self.context.hypotheses[:5], 1):
            lines.extend([
                f"### {i}. {h.attack_type.upper()}",
                f"",
                f"**Endpoint:** `{h.endpoint.get('url', 'N/A')}`  ",
                f"**Probabilidad:** {h.probability}  ",
                f"**Impacto:** {h.impact}  ",
                f"**Prioridad:** {h.priority}  ",
                f"",
                f"{h.hypothesis_text}",
                f"",
                f"**Pasos de verificación:**",
            ])
            for step in h.verification_steps:
                lines.append(f"- {step}")
            lines.append(f"")
        
        # Hallazgos JS de alto valor
        high_value_js = [f for f in self.context.js_findings if f.priority > 30][:5]
        if high_value_js:
            lines.extend([
                f"---",
                f"",
                f"## Hallazgos JavaScript de Alto Valor",
                f""
            ])
            for f in high_value_js:
                lines.extend([
                    f"### {f.finding_type} ({f.priority} pts)",
                    f"",
                    f"**Archivo:** `{f.file_url}`  ",
                    f"**Match:** `{f.pattern_matched[:100]}...`  ",
                    f"",
                    f"{f.llm_analysis[:500] if f.llm_analysis else 'Sin análisis LLM'}",
                    f""
                ])
        
        lines.append(f"---")
        lines.append(f"")
        lines.append(f"*Generado por vuln-agent*")
        
        return '\n'.join(lines)
    
    # Helpers para serialización
    def _recon_to_dict(self, r: Optional[ReconResult]) -> Optional[Dict]:
        if not r:
            return None
        return {
            "domain": r.domain,
            "subdomains_count": len(r.subdomains),
            "alive_hosts_count": len(r.alive_hosts),
            "js_files_count": len(r.js_files),
            "metadata": r.metadata
        }
    
    def _crawl_to_dict(self, c: Optional[CrawlResult]) -> Optional[Dict]:
        if not c:
            return None
        return {
            "base_url": c.base_url,
            "endpoints_count": len(c.endpoints),
            "js_files_count": len(c.js_files),
            "app_model": c.app_model[:500] if c.app_model else ""  # Truncar
        }
    
    def _js_finding_to_dict(self, f: JSFinding) -> Dict:
        return {
            "file": f.file_url,
            "type": f.finding_type,
            "priority": f.priority,
            "match": f.pattern_matched[:200]
        }
    
    def _hypothesis_to_dict(self, h: Hypothesis) -> Dict:
        return {
            "endpoint": h.endpoint.get("url", "N/A"),
            "type": h.attack_type,
            "priority": h.priority,
            "probability": h.probability,
            "impact": h.impact,
            "hypothesis": h.hypothesis_text[:500]
        }
    
    # Notificaciones
    async def _notify(self, message: str):
        """Envía notificación via Telegram"""
        if self.telegram_callback:
            try:
                await self.telegram_callback(message)
            except Exception as e:
                self.logger.error(f"Error notificando: {e}")
    
    async def _notify_phase_complete(self, phase: str):
        """Notifica completitud de fase"""
        messages = {
            "recon": self._get_recon_summary(),
            "crawl": self._get_crawl_summary(),
            "js_analysis": self._get_js_summary(),
            "logic_hunt": self._get_logic_summary(),
            "reporting": "📊 *Reporte generado*"
        }
        
        await self._notify(messages.get(phase, f"✅ Fase `{phase}` completada"))
    
    def _get_recon_summary(self) -> str:
        if not self.context.recon_result:
            return "🔍 *Recon completado* (sin datos)"
        m = self.context.recon_result.metadata
        return (
            f"🔍 *Recon completado*\n"
            f"Subdominios: `{m.get('total_subdomains', 0)}`\n"
            f"Hosts vivos: `{m.get('alive_hosts', 0)}`\n"
            f"URLs históricas: `{m.get('historical_urls', 0)}`\n"
            f"Archivos JS: `{m.get('js_files_found', 0)}`"
        )
    
    def _get_crawl_summary(self) -> str:
        if not self.context.crawl_result:
            return "🕷️ *Crawl completado* (sin datos)"
        
        model = self.context.crawl_result.app_model[:800] if self.context.crawl_result.app_model else "Sin modelo"
        return (
            f"🕷️ *Crawl completado*\n"
            f"Endpoints: `{len(self.context.crawl_result.endpoints)}`\n"
            f"Archivos JS: `{len(self.context.crawl_result.js_files)}`\n\n"
            f"*Modelo de la app:*\n{model}..."
        )
    
    def _get_js_summary(self) -> str:
        high = len([f for f in self.context.js_findings if f.priority > 30])
        return (
            f"📜 *Análisis JS completado*\n"
            f"Hallazgos totales: `{len(self.context.js_findings)}`\n"
            f"De alto valor: `{high}`"
        )
    
    def _get_logic_summary(self) -> str:
        top = self.context.hypotheses[:5]
        msg = "🎯 *Top hipótesis de ataque:*\n\n"
        for i, h in enumerate(top, 1):
            url = h.endpoint.get('url', 'N/A')[:50]
            msg += f"*{i}.* `{url}...`\n"
            msg += f"Tipo: {h.attack_type} | Score: `{h.priority}`\n\n"
        return msg
    
    async def _wait_for_approval(self, phase: str) -> bool:
        """Espera aprobación del usuario para continuar"""
        if not self.approval_callback:
            return True
        
        try:
            return await self.approval_callback(phase)
        except Exception as e:
            self.logger.error(f"Error esperando aprobación: {e}")
            return True  # Continuar por defecto
