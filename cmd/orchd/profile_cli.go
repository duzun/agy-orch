package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/duzun/agy-orch/internal/profiler"
)

var ctlStdout io.Writer = os.Stdout

// reorderProfileArgs allows flags both before and after an optional positional conversation_id
// (e.g. "orchd ctl profile <conv_id> --subagents --json" or "orchd ctl profile --subagents <conv_id>").
func reorderProfileArgs(args []string) []string {
	var flags []string
	var pos []string
	valueFlags := map[string]bool{
		"--limit": true, "-limit": true,
		"--sort": true, "-sort": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func runCtlProfile(w io.Writer, baseURL, token string, args []string) error {
	fs := flag.NewFlagSet("profile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	limit := fs.Int("limit", profiler.DefaultLeaderboardLimit, "max sessions in leaderboard")
	sortBy := fs.String("sort", "uncached", "leaderboard sort: uncached|total|output")
	subagents := fs.Bool("subagents", false, "include child subagent rollup")
	asJSON := fs.Bool("json", false, "output raw JSON")
	if err := fs.Parse(reorderProfileArgs(args)); err != nil {
		return fmt.Errorf("usage: orchd ctl profile [conversation_id] [--limit N] [--sort uncached|total|output] [--subagents] [--json]: %w", err)
	}

	if fs.NArg() > 1 {
		return fmt.Errorf("usage: orchd ctl profile [conversation_id] [--limit N] [--sort uncached|total|output] [--subagents] [--json]")
	}

	if fs.NArg() == 0 {
		q := url.Values{}
		if *limit > 0 {
			q.Set("limit", fmt.Sprintf("%d", *limit))
		}
		if strings.TrimSpace(*sortBy) != "" {
			q.Set("sort", strings.TrimSpace(*sortBy))
		}
		path := "/v1/sessions/profile"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		data, status, err := ctlRequestBytes(baseURL, token, "GET", path)
		if err != nil {
			return err
		}
		if status >= 400 {
			return formatHTTPError(status, data)
		}
		if *asJSON {
			return writePrettyJSONBytes(w, data)
		}
		var resp struct {
			NodeID        string                    `json:"node_id"`
			Sort          string                    `json:"sort"`
			Limit         int                       `json:"limit"`
			TotalSessions int                       `json:"total_sessions"`
			Sessions      []profiler.SessionSummary `json:"sessions"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			return fmt.Errorf("decode leaderboard: %w", err)
		}
		return formatLeaderboardTable(w, resp.NodeID, resp.Sort, resp.TotalSessions, resp.Sessions)
	}

	convID := strings.TrimSpace(fs.Arg(0))
	path := "/v1/sessions/" + url.PathEscape(convID) + "/profile"
	if *subagents {
		path += "?subagents=true"
	}
	data, status, err := ctlRequestBytes(baseURL, token, "GET", path)
	if err != nil {
		return err
	}
	if status >= 400 {
		return formatHTTPError(status, data)
	}
	if *asJSON {
		return writePrettyJSONBytes(w, data)
	}
	var prof profiler.SessionProfile
	if err := json.Unmarshal(data, &prof); err != nil {
		return fmt.Errorf("decode session profile: %w", err)
	}
	return formatSessionProfileText(w, &prof)
}

func ctlRequestBytes(baseURL, token, method, path string) ([]byte, int, error) {
	req, err := http.NewRequest(method, baseURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return data, resp.StatusCode, err
}

func formatHTTPError(status int, data []byte) error {
	var errObj struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &errObj) == nil && strings.TrimSpace(errObj.Error) != "" {
		return fmt.Errorf("HTTP %d: %s", status, errObj.Error)
	}
	return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(data)))
}

func writePrettyJSONBytes(w io.Writer, data []byte) error {
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") == nil {
		_, err := fmt.Fprintln(w, pretty.String())
		return err
	}
	_, err := fmt.Fprintln(w, string(data))
	return err
}

func fmtTok(n int64) string {
	abs := n
	sign := ""
	if abs < 0 {
		sign = "-"
		abs = -abs
	}
	switch {
	case abs >= 1_000_000:
		return fmt.Sprintf("%s%.2fM", sign, float64(abs)/1_000_000.0)
	case abs >= 10_000:
		return fmt.Sprintf("%s%.1fk", sign, float64(abs)/1_000.0)
	case abs >= 1_000:
		return fmt.Sprintf("%s%.2fk", sign, float64(abs)/1_000.0)
	default:
		return fmt.Sprintf("%s%d", sign, abs)
	}
}

func fmtBytes(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1fMiB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1fKiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func truncateText(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	if max <= 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

func formatLeaderboardTable(w io.Writer, nodeID, sortBy string, total int, sessions []profiler.SessionSummary) error {
	if nodeID != "" {
		fmt.Fprintf(w, "Session Token Leaderboard (node=%s, sort=%s, showing %d/%d)\n\n", nodeID, sortBy, len(sessions), total)
	} else {
		fmt.Fprintf(w, "Session Token Leaderboard (sort=%s, showing %d/%d)\n\n", sortBy, len(sessions), total)
	}
	if len(sessions) == 0 {
		fmt.Fprintln(w, "(no local transcripts found)")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tMODELS\tTURNS\tUNCACHED\tCACHE_READ\tCACHE%\tOUTPUT\tPEAK_CTX")
	for _, s := range sessions {
		label := s.ConversationID
		if len(label) > 12 {
			label = label[:12]
		}
		if s.Title != "" {
			label = fmt.Sprintf("%s  %s", label, truncateText(s.Title, 34))
		}
		models := strings.Join(s.Models, ",")
		if models == "" {
			models = "-"
		} else {
			models = truncateText(models, 28)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%.1f%%\t%s\t%s\n",
			label,
			models,
			s.PlannerTurns,
			fmtTok(s.UncachedInputTokens),
			fmtTok(s.CacheReadTokens),
			s.CacheHitPct,
			fmtTok(s.OutputTokens),
			fmtTok(s.PeakContextTokens),
		)
	}
	return tw.Flush()
}

func formatSessionProfileText(w io.Writer, p *profiler.SessionProfile) error {
	fmt.Fprintf(w, "Session Profile: %s\n", p.ConversationID)
	if p.Title != "" {
		fmt.Fprintf(w, "Title:           %s\n", p.Title)
	}
	if p.Workspace != "" {
		fmt.Fprintf(w, "Workspace:       %s\n", p.Workspace)
	}
	if p.Totals.FirstTS != "" || p.Totals.LastTS != "" {
		fmt.Fprintf(w, "Window:          %s -> %s\n", p.Totals.FirstTS, p.Totals.LastTS)
	}
	fmt.Fprintf(w, "Totals:          steps=%d turns=%d checkpoints=%d size=%s\n",
		p.Totals.Steps, p.Totals.PlannerTurns, p.Totals.Checkpoints, fmtBytes(p.Totals.TranscriptBytes))
	fmt.Fprintf(w, "Tokens:          uncached=%s cache_read=%s total_prompt=%s (cache_hit=%.1f%%) output=%s peak_ctx=%s\n",
		fmtTok(p.Totals.UncachedInputTokens),
		fmtTok(p.Totals.CacheReadTokens),
		fmtTok(p.Totals.TotalPromptTokens),
		p.Totals.CacheHitPct,
		fmtTok(p.Totals.OutputTokens),
		fmtTok(p.Totals.PeakContextTokens),
	)

	if len(p.Models) > 0 {
		fmt.Fprintln(w, "\nPer-Model Breakdown:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "MODEL\tTURNS\tUNCACHED\tCACHE_READ\tTOTAL_PROMPT\tCACHE%\tOUTPUT")
		for _, m := range p.Models {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%.1f%%\t%s\n",
				m.Model, m.Turns,
				fmtTok(m.UncachedInputTokens),
				fmtTok(m.CacheReadTokens),
				fmtTok(m.TotalPromptTokens),
				m.CacheHitPct,
				fmtTok(m.OutputTokens),
			)
		}
		_ = tw.Flush()
	}

	if len(p.TopToolOutputs) > 0 {
		fmt.Fprintln(w, "\nTop Tool Output Hotspots:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "STEP\tTOOL\tTARGET\tSIZE\tEST_TOK\tTRUNC")
		limit := len(p.TopToolOutputs)
		if limit > 10 {
			limit = 10
		}
		for _, h := range p.TopToolOutputs[:limit] {
			trunc := ""
			if h.Truncated {
				trunc = "yes"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n",
				h.StepIndex, h.ToolName, truncateText(h.Target, 48),
				fmtBytes(int64(h.Bytes)), fmtTok(int64(h.EstTokens)), trunc)
		}
		_ = tw.Flush()
	}

	if len(p.TopMessages) > 0 {
		fmt.Fprintln(w, "\nTop User/System Messages:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "STEP\tTYPE\tSNIPPET\tSIZE\tEST_TOK")
		limit := len(p.TopMessages)
		if limit > 5 {
			limit = 5
		}
		for _, m := range p.TopMessages[:limit] {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
				m.StepIndex, m.ToolName, truncateText(m.Target, 48),
				fmtBytes(int64(m.Bytes)), fmtTok(int64(m.EstTokens)))
		}
		_ = tw.Flush()
	}

	if len(p.RepeatedReads) > 0 {
		fmt.Fprintln(w, "\nRepeated File Reads:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "COUNT\tSIZE\tEST_TOK\tPATH")
		for _, r := range p.RepeatedReads {
			fmt.Fprintf(tw, "%dx\t%s\t%s\t%s\n", r.Count, fmtBytes(int64(r.TotalBytes)), fmtTok(int64(r.EstTokens)), r.Path)
		}
		_ = tw.Flush()
	}

	if len(p.CacheMissSpikes) > 0 {
		fmt.Fprintln(w, "\nCache-Miss Spikes (cache_read=0, input>=10k after turn 1):")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "TURN\tSTEP\tMODEL\tUNCACHED\tAFTER_CHECKPOINT")
		for _, sp := range p.CacheMissSpikes {
			ac := "no"
			if sp.AfterCheckpoint {
				ac = "yes"
			}
			fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\n", sp.Turn, sp.StepIndex, sp.Model, fmtTok(sp.InputTokens), ac)
		}
		_ = tw.Flush()
	}

	if p.Rollup != nil {
		fmt.Fprintf(w, "\nSubagent Rollup (%d sessions, %d missing):\n", p.Rollup.SessionCount, p.Rollup.MissingSubagents)
		fmt.Fprintf(w, "Combined Tokens: uncached=%s cache_read=%s total_prompt=%s (cache_hit=%.1f%%) output=%s peak_ctx=%s\n",
			fmtTok(p.Rollup.UncachedInputTokens),
			fmtTok(p.Rollup.CacheReadTokens),
			fmtTok(p.Rollup.TotalPromptTokens),
			p.Rollup.CacheHitPct,
			fmtTok(p.Rollup.OutputTokens),
			fmtTok(p.Rollup.PeakContextTokens),
		)
		if len(p.Subagents) > 0 {
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "DEPTH\tSUBAGENT\tTURNS\tUNCACHED\tCACHE%\tOUTPUT\tSTATUS")
			for _, sub := range p.Subagents {
				st := "ok"
				if sub.Missing {
					st = "missing"
				}
				label := sub.ConversationID
				if len(label) > 12 {
					label = label[:12]
				}
				if sub.Title != "" {
					label = fmt.Sprintf("%s %s", label, truncateText(sub.Title, 28))
				}
				fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%.1f%%\t%s\t%s\n",
					sub.Depth, label, sub.Totals.PlannerTurns,
					fmtTok(sub.Totals.UncachedInputTokens), sub.Totals.CacheHitPct,
					fmtTok(sub.Totals.OutputTokens), st)
			}
			_ = tw.Flush()
		}
	} else if len(p.SubagentIDs) > 0 {
		fmt.Fprintf(w, "\nSubagents Discovered: %d (pass --subagents for tree rollup)\n", len(p.SubagentIDs))
	}

	if len(p.Hints) > 0 {
		fmt.Fprintln(w, "\nOptimization Hints:")
		for _, h := range p.Hints {
			fmt.Fprintf(w, "  [%s] %s\n", strings.ToUpper(h.Severity), h.Message)
		}
	}
	return nil
}
