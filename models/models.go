package models

import (
	"time"
)

// Event represents the normalized event from the database
type Event struct {
	ID            string    `json:"id"`
	Source        string    `json:"source"`
	SourceEventID string    `json:"source_event_id,omitempty"`
	Type          string    `json:"type"`
	Timestamp     time.Time `json:"occurred_at"`
	Service       string    `json:"service,omitempty"`
	Environment   string    `json:"environment"`
	Severity      string    `json:"severity"`
	Title         string    `json:"title"`
	Status        string    `json:"status"`
	// AlertSummary, AlertDescription and AlertValue are the source alert's
	// annotations: what the rule observed, not just its name.
	AlertSummary     string            `json:"alert_summary,omitempty"`
	AlertDescription string            `json:"alert_description,omitempty"`
	AlertValue       string            `json:"alert_value,omitempty"`
	AlertSourceURL   string            `json:"alert_source_url,omitempty"`
	AlertSilenceURL  string            `json:"alert_silence_url,omitempty"`
	Labels           map[string]string `json:"labels"`
}

// Incident represents a correlated group of events
type Incident struct {
	ID               string    `json:"id"`
	Title            string    `json:"title"`
	Status           string    `json:"status"`
	StartedAt        time.Time `json:"started_at"`
	ResolvedAt       time.Time `json:"resolved_at,omitempty"`
	Severity         string    `json:"severity,omitempty"`
	AffectedServices []string  `json:"affected_services"`
	EventIDs         []string  `json:"event_ids"`
}

// HealthResponse represents the health check response
type HealthResponse struct {
	Status              string    `json:"status"`
	Timestamp           time.Time `json:"timestamp"`
	LastRun             time.Time `json:"last_run"`
	Running             bool      `json:"running"`
	TimeWindow          string    `json:"time_window"`
	Uptime              string    `json:"uptime,omitempty"`
	Version             string    `json:"version,omitempty"`
	Error               string    `json:"error,omitempty"`
	CircuitBreakerState string    `json:"circuit_breaker_state,omitempty"`
	Errors              []string  `json:"errors,omitempty"`
}

// StatusResponse represents the status response
type StatusResponse struct {
	LastRun    time.Time `json:"last_run"`
	Running    bool      `json:"running"`
	Uptime     string    `json:"uptime"`
	Version    string    `json:"version"`
	TimeWindow string    `json:"time_window"`
	Interval   string    `json:"interval"`
	Mode       string    `json:"mode"`
}

// TriggerResponse represents the manual trigger response
type TriggerResponse struct {
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}
