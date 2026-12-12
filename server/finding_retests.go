package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wachanga173/wachangasecurity/agent"
	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/intercept"
	actool "wachanga/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest additional notes cannot exceed 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "finding retest agent does not exist or is disabled; please configure retester in Agent management")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "please enable and bind tool for the retest agent: "+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "service is shutting down")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the finding evidence snapshot, retest status, additional notes, and current task constraints associated with this retest session. Takes no arguments and only reads this session.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("this session is not associated with a retest record; please initiate a retest from finding details"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints})
			}),
		wrTool("record_finding_retest_result", "Save the single verdict for the current retest session; the original finding evidence and report remain unchanged. When the session ends successfully with verdict fixed, the system automatically sets the finding status to fixed; other verdicts preserve the original status. You must provide evidence of what was actually checked in this round, or state the blocking reason if inconclusive.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":  strParam("Summary of this retest verdict"),
				"evidence": strParam("Markdown: actual steps, observations, comparisons, and basis for the verdict in this round; if inconclusive, list what was checked and the blocking reason"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// containsCJK reports whether s contains any CJK Unified Ideograph.
func containsCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// refreshToolsIfCJK upgrades seeded system tools whose DB description or schema
// still contains untranslated Chinese text, preserving agent bindings and enabled state.
func (s *Server) refreshToolsIfCJK(tools []actool.CoreTool) error {
	for _, t := range tools {
		row, err := s.m.pg.GetTool(t.Name())
		if err != nil {
			return err
		}
		if row == nil || !row.System {
			continue
		}
		if !containsCJK(row.Description) && !containsCJK(string(row.Schema)) {
			continue
		}
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			return err
		}
	}
	return nil
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	tools := s.findingRetestTools()
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done != "true" {
		var id int64
		err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
		VALUES ($1,'Finding Retester','Manually launched from finding details; reads original evidence and saves an independent retest verdict.','assistant',false,true)
		ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if id > 0 {
			var pid int64
			if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
			VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
				return err
			}
			if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.migrateFindingRetesterToEnglish(tools)
}

func (s *Server) migrateFindingRetesterToEnglish(tools []actool.CoreTool) error {
	const flag = "finding_retester_en_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return nil
	}
	if err := s.refreshToolsIfCJK(tools); err != nil {
		return err
	}
	a, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return err
	}
	if a != nil {
		if containsCJK(a.Name) || containsCJK(a.Description) {
			if _, err := s.m.pg.Exec(`UPDATE agents SET name='Finding Retester', description='Manually launched from finding details; reads original evidence and saves an independent retest verdict.' WHERE id=$1`, a.ID); err != nil {
				return err
			}
		}
		rows, err := s.m.pg.Query(`SELECT id, note, template_text FROM agent_prompts WHERE agent_id=$1`, a.ID)
		if err != nil {
			return err
		}
		type promptFix struct {
			id   int64
			note string
			text string
		}
		var fixes []promptFix
		for rows.Next() {
			var id int64
			var note, text string
			if err := rows.Scan(&id, &note, &text); err != nil {
				rows.Close()
				return err
			}
			newNote := note
			if containsCJK(note) {
				newNote = "built-in default"
			}
			newText := strings.ReplaceAll(text, "Reply in concise Chinese.", "Reply in concise English.")
			if newNote != note || newText != text {
				fixes = append(fixes, promptFix{id: id, note: newNote, text: newText})
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, fx := range fixes {
			if _, err := s.m.pg.Exec(`UPDATE agent_prompts SET note=$2, template_text=$3 WHERE id=$1`, fx.id, fx.note, fx.text); err != nil {
				return err
			}
		}
	}
	return s.m.pg.SetSetting(flag, "true")
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}
