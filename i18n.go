package main

import (
	"fmt"
	"net/http"
	"strings"
)

// Public pages (dashboards, monitor pages, reports) speak the visitor's language; the admin pages are English.
// Keys are the English text. A missing translation falls back to English.
var catalog = map[string]map[string]string{
	"de": {
		"All systems operational": "Alle Systeme betriebsbereit", "Every monitor passed its latest check.": "Jeder Monitor hat seine letzte Prüfung bestanden.",
		"1 monitor is down": "1 Monitor ist ausgefallen", "%d monitors are down": "%d Monitore sind ausgefallen",
		"Failing monitors are listed below with their latest result.": "Ausgefallene Monitore stehen unten mit ihrem letzten Ergebnis.",
		"Some monitors are degraded":                                  "Einige Monitore sind beeinträchtigt", "They work, but are slow or something expires soon.": "Sie funktionieren, sind aber langsam oder etwas läuft bald ab.",
		"Waiting for the first checks": "Warte auf die ersten Prüfungen", "Results appear within a minute.": "Ergebnisse erscheinen innerhalb einer Minute.",
		"up": "verfügbar", "down": "ausgefallen", "degraded": "beeinträchtigt", "paused": "pausiert", "maintenance": "Wartung", "unknown": "unbekannt",
		"pending / paused": "ausstehend / pausiert", "avg response": "Ø Antwortzeit", "uptime 30d": "Verfügbarkeit 30 T",
		"No data yet": "Noch keine Daten", "Paused": "Pausiert", "Older": "Älter", "Last check": "Letzte Prüfung", "90 days ago": "vor 90 Tagen", "Today": "Heute",
		"Planned maintenance": "Geplante Wartung", "Incident": "Störung", "ongoing": "andauernd", "maintenance now": "Wartung läuft",
		"scheduled": "geplant", "resolved": "behoben", "active": "aktiv", "investigating": "Untersuchung", "identified": "Ursache gefunden", "monitoring": "Beobachtung",
		"Incident feed": "Störungs-Feed", "Homepage": "Startseite", "Monthly report": "Monatsbericht", "Updated": "Aktualisiert",
		"Subscribe to updates": "Updates abonnieren", "Subscribe": "Abonnieren", "Your email": "Ihre E-Mail",
		"Response time": "Antwortzeit", "Uptime": "Verfügbarkeit", "Status changes": "Statuswechsel", "Last 90 days": "Letzte 90 Tage",
		"24 hours": "24 Stunden", "7 days": "7 Tage", "30 days": "30 Tage", "90 days": "90 Tage", "1 year": "1 Jahr",
		"p95 response (24h)": "p95-Antwortzeit (24 h)", "avg response (24h)": "Ø Antwortzeit (24 h)", "Certificate expires": "Zertifikat läuft ab", "Domain expires": "Domain läuft ab",
		"No changes yet.": "Noch keine Wechsel.", "Back": "Zurück", "Monitor": "Monitor", "Group": "Gruppe", "Downtime": "Ausfallzeit", "Incidents": "Störungen",
		"No data for this period.": "Keine Daten für diesen Zeitraum.", "Download CSV": "CSV herunterladen", "Month": "Monat",
		"Recent incidents": "Letzte Störungen", "became": "wurde",
	},
	"fr": {
		"All systems operational": "Tous les systèmes sont opérationnels", "Every monitor passed its latest check.": "Chaque moniteur a réussi son dernier contrôle.",
		"1 monitor is down": "1 moniteur est en panne", "%d monitors are down": "%d moniteurs sont en panne",
		"Failing monitors are listed below with their latest result.": "Les moniteurs en panne sont listés ci-dessous avec leur dernier résultat.",
		"Some monitors are degraded":                                  "Certains moniteurs sont dégradés", "They work, but are slow or something expires soon.": "Ils fonctionnent, mais sont lents ou quelque chose expire bientôt.",
		"Waiting for the first checks": "En attente des premiers contrôles", "Results appear within a minute.": "Les résultats arrivent d'ici une minute.",
		"up": "disponible", "down": "en panne", "degraded": "dégradé", "paused": "en pause", "maintenance": "maintenance", "unknown": "inconnu",
		"pending / paused": "en attente / en pause", "avg response": "réponse moy.", "uptime 30d": "disponibilité 30 j",
		"No data yet": "Pas encore de données", "Paused": "En pause", "Older": "Plus ancien", "Last check": "Dernier contrôle", "90 days ago": "il y a 90 jours", "Today": "Aujourd'hui",
		"Planned maintenance": "Maintenance planifiée", "Incident": "Incident", "ongoing": "en cours", "maintenance now": "maintenance en cours",
		"scheduled": "planifié", "resolved": "résolu", "active": "actif", "investigating": "investigation", "identified": "identifié", "monitoring": "surveillance",
		"Incident feed": "Flux des incidents", "Homepage": "Site web", "Monthly report": "Rapport mensuel", "Updated": "Mis à jour",
		"Subscribe to updates": "S'abonner aux mises à jour", "Subscribe": "S'abonner", "Your email": "Votre e-mail",
		"Response time": "Temps de réponse", "Uptime": "Disponibilité", "Status changes": "Changements d'état", "Last 90 days": "90 derniers jours",
		"24 hours": "24 heures", "7 days": "7 jours", "30 days": "30 jours", "90 days": "90 jours", "1 year": "1 an",
		"p95 response (24h)": "réponse p95 (24 h)", "avg response (24h)": "réponse moy. (24 h)", "Certificate expires": "Le certificat expire", "Domain expires": "Le domaine expire",
		"No changes yet.": "Aucun changement.", "Back": "Retour", "Monitor": "Moniteur", "Group": "Groupe", "Downtime": "Indisponibilité", "Incidents": "Incidents",
		"No data for this period.": "Aucune donnée pour cette période.", "Download CSV": "Télécharger le CSV", "Month": "Mois",
		"Recent incidents": "Incidents récents", "became": "est passé à",
	},
	"es": {
		"All systems operational": "Todos los sistemas operativos", "Every monitor passed its latest check.": "Todos los monitores pasaron su última comprobación.",
		"1 monitor is down": "1 monitor está caído", "%d monitors are down": "%d monitores están caídos",
		"Failing monitors are listed below with their latest result.": "Los monitores con fallos aparecen abajo con su último resultado.",
		"Some monitors are degraded":                                  "Algunos monitores están degradados", "They work, but are slow or something expires soon.": "Funcionan, pero van lentos o algo caduca pronto.",
		"Waiting for the first checks": "Esperando las primeras comprobaciones", "Results appear within a minute.": "Los resultados aparecen en un minuto.",
		"up": "operativo", "down": "caído", "degraded": "degradado", "paused": "en pausa", "maintenance": "mantenimiento", "unknown": "desconocido",
		"pending / paused": "pendiente / en pausa", "avg response": "respuesta media", "uptime 30d": "disponibilidad 30 d",
		"No data yet": "Aún sin datos", "Paused": "En pausa", "Older": "Más antiguo", "Last check": "Última comprobación", "90 days ago": "hace 90 días", "Today": "Hoy",
		"Planned maintenance": "Mantenimiento programado", "Incident": "Incidente", "ongoing": "en curso", "maintenance now": "mantenimiento en curso",
		"scheduled": "programado", "resolved": "resuelto", "active": "activo", "investigating": "investigando", "identified": "identificado", "monitoring": "vigilando",
		"Incident feed": "Feed de incidentes", "Homepage": "Sitio web", "Monthly report": "Informe mensual", "Updated": "Actualizado",
		"Subscribe to updates": "Suscribirse a novedades", "Subscribe": "Suscribirse", "Your email": "Tu correo",
		"Response time": "Tiempo de respuesta", "Uptime": "Disponibilidad", "Status changes": "Cambios de estado", "Last 90 days": "Últimos 90 días",
		"24 hours": "24 horas", "7 days": "7 días", "30 days": "30 días", "90 days": "90 días", "1 year": "1 año",
		"p95 response (24h)": "respuesta p95 (24 h)", "avg response (24h)": "respuesta media (24 h)", "Certificate expires": "El certificado caduca", "Domain expires": "El dominio caduca",
		"No changes yet.": "Aún sin cambios.", "Back": "Volver", "Monitor": "Monitor", "Group": "Grupo", "Downtime": "Tiempo caído", "Incidents": "Incidentes",
		"No data for this period.": "Sin datos para este periodo.", "Download CSV": "Descargar CSV", "Month": "Mes",
		"Recent incidents": "Incidentes recientes", "became": "pasó a",
	},
}

// tr translates text into lang.
func tr(lang, text string) string {
	if v, ok := catalog[lang][text]; ok {
		return v
	}
	return text
}

// trf translates a format string and fills it in.
func trf(lang, format string, args ...any) string { return fmt.Sprintf(tr(lang, format), args...) }

// lang picks the page language: the dashboard's own, else the best of the browser's Accept-Language, else English.
func (s *server) lang(r *http.Request, forced string) string {
	if forced != "" {
		return forced
	}
	for part := range strings.SplitSeq(r.Header.Get("Accept-Language"), ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if base == "en" {
			return "en"
		}
		if _, ok := catalog[base]; ok {
			return base
		}
	}
	return "en"
}
