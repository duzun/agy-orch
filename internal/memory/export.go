package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const readOnlyBanner = "<!-- AUTO-GENERATED READ-ONLY VIEW — DO NOT EDIT -->"

// ExportMarkdown atomically generates INDEX.md and scopes/<slug>.md from active
// rows in the SQLite store and removes stale scope files.
func (s *Store) ExportMarkdown(ctx context.Context, exportDir string) error {
	dir := strings.TrimSpace(exportDir)
	if dir == "" {
		return fmt.Errorf("%w: export directory is required", ErrInvalid)
	}
	scopesDir := filepath.Join(dir, "scopes")
	if err := os.MkdirAll(scopesDir, 0o755); err != nil {
		return fmt.Errorf("create scopes dir: %w", err)
	}

	stats, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	entities, err := s.listActiveEntities(ctx)
	if err != nil {
		return err
	}
	memories, err := s.listActiveMemories(ctx)
	if err != nil {
		return err
	}
	relations, err := s.listActiveRelations(ctx)
	if err != nil {
		return err
	}

	entityByID := make(map[string]Entity, len(entities))
	for _, e := range entities {
		entityByID[e.ID] = e
	}

	byScope := make(map[string][]Memory)
	for _, m := range memories {
		sc := m.Scope
		if sc == "" {
			sc = DefaultScope
		}
		byScope[sc] = append(byScope[sc], m)
	}

	nonGlobalScopes := make([]string, 0, len(byScope))
	for sc := range byScope {
		if sc != DefaultScope {
			nonGlobalScopes = append(nonGlobalScopes, sc)
		}
	}
	sort.Strings(nonGlobalScopes)

	slugs := assignScopeSlugs(nonGlobalScopes)
	expectedFiles := make(map[string]bool, len(nonGlobalScopes))

	// Write each non-global scope file atomically.
	for _, sc := range nonGlobalScopes {
		slug := slugs[sc]
		filename := slug + ".md"
		expectedFiles[filename] = true
		content := renderScopeMarkdown(sc, byScope[sc], entityByID, relations)
		if err := writeFileAtomic(filepath.Join(scopesDir, filename), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write scope %s: %w", sc, err)
		}
	}

	// Remove stale markdown files in scopes/.
	entries, err := os.ReadDir(scopesDir)
	if err != nil {
		return fmt.Errorf("read scopes dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".md") && !expectedFiles[name] {
			_ = os.Remove(filepath.Join(scopesDir, name))
		}
	}

	// Write INDEX.md atomically.
	indexContent := renderIndexMarkdown(stats, byScope[DefaultScope], entities, entityByID, relations, nonGlobalScopes, slugs)
	if err := writeFileAtomic(filepath.Join(dir, "INDEX.md"), []byte(indexContent), 0o644); err != nil {
		return fmt.Errorf("write INDEX.md: %w", err)
	}
	return nil
}

func renderIndexMarkdown(
	stats Stats,
	globalMems []Memory,
	entities []Entity,
	entityByID map[string]Entity,
	relations []Relation,
	nonGlobalScopes []string,
	slugs map[string]string,
) string {
	var b strings.Builder
	b.WriteString(readOnlyBanner + "\n\n")
	b.WriteString("# Shared Cross-Node Memory Index\n\n")

	b.WriteString("## Stats\n\n")
	b.WriteString(fmt.Sprintf("- **Active Memories:** %d (tombstones: %d)\n", stats.MemoriesActive, stats.MemoriesDeleted))
	b.WriteString(fmt.Sprintf("- **Active Entities:** %d (tombstones: %d)\n", stats.EntitiesActive, stats.EntitiesDeleted))
	b.WriteString(fmt.Sprintf("- **Active Relations:** %d (tombstones: %d)\n", stats.RelationsActive, stats.RelationsDeleted))
	b.WriteString(fmt.Sprintf("- **Scopes:** %d\n", len(stats.Scopes)))
	if stats.MaxUpdatedAtNs > 0 {
		b.WriteString(fmt.Sprintf("- **Latest Update (UTC):** `%s`\n", time.Unix(0, stats.MaxUpdatedAtNs).UTC().Format(time.RFC3339)))
	}
	b.WriteString("\n")

	b.WriteString("## Global Memories\n\n")
	writeMemoriesByKind(&b, globalMems)

	b.WriteString("## Entities\n\n")
	if len(entities) == 0 {
		b.WriteString("_No active entities._\n\n")
	} else {
		for _, e := range entities {
			typePart := ""
			if e.Type != "" {
				typePart = " (" + e.Type + ")"
			}
			b.WriteString(fmt.Sprintf("- **%s**%s — `%s`\n", e.Name, typePart, e.ID))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Relations\n\n")
	writeRelationsList(&b, relations, entityByID)

	b.WriteString("## Scopes\n\n")
	if len(nonGlobalScopes) == 0 {
		b.WriteString("_No additional scopes._\n")
	} else {
		for _, sc := range nonGlobalScopes {
			slug := slugs[sc]
			b.WriteString(fmt.Sprintf("- [`%s`](scopes/%s.md) (%d)\n", sc, slug, stats.Scopes[sc]))
		}
	}
	return b.String()
}

func renderScopeMarkdown(scope string, mems []Memory, entityByID map[string]Entity, allRelations []Relation) string {
	var b strings.Builder
	b.WriteString(readOnlyBanner + "\n\n")
	b.WriteString(fmt.Sprintf("# Scope: `%s`\n\n", scope))
	b.WriteString("[Back to INDEX](../INDEX.md)\n\n")

	b.WriteString("## Memories\n\n")
	writeMemoriesByKind(&b, mems)

	refEntityIDs := make(map[string]bool)
	for _, m := range mems {
		if m.EntityID != "" {
			refEntityIDs[m.EntityID] = true
		}
	}

	var relEntities []Entity
	for id := range refEntityIDs {
		if e, ok := entityByID[id]; ok {
			relEntities = append(relEntities, e)
		}
	}
	sort.Slice(relEntities, func(i, j int) bool {
		if relEntities[i].Type != relEntities[j].Type {
			return relEntities[i].Type < relEntities[j].Type
		}
		if relEntities[i].Name != relEntities[j].Name {
			return relEntities[i].Name < relEntities[j].Name
		}
		return relEntities[i].ID < relEntities[j].ID
	})

	var relRelations []Relation
	for _, r := range allRelations {
		if refEntityIDs[r.FromEntity] || refEntityIDs[r.ToEntity] {
			relRelations = append(relRelations, r)
		}
	}

	if len(relEntities) > 0 {
		b.WriteString("## Related Entities\n\n")
		for _, e := range relEntities {
			typePart := ""
			if e.Type != "" {
				typePart = " (" + e.Type + ")"
			}
			b.WriteString(fmt.Sprintf("- **%s**%s — `%s`\n", e.Name, typePart, e.ID))
		}
		b.WriteString("\n")
	}
	if len(relRelations) > 0 {
		b.WriteString("## Related Relations\n\n")
		writeRelationsList(&b, relRelations, entityByID)
	}
	return b.String()
}

func writeMemoriesByKind(b *strings.Builder, mems []Memory) {
	if len(mems) == 0 {
		b.WriteString("_No active memories._\n\n")
		return
	}
	byKind := make(map[string][]Memory)
	for _, m := range mems {
		k := m.Kind
		if k == "" {
			k = DefaultKind
		}
		byKind[k] = append(byKind[k], m)
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	priority := map[string]int{
		"constraint": 0,
		"decision":   1,
		"preference": 2,
		"fact":       3,
	}
	sort.Slice(kinds, func(i, j int) bool {
		pi, okI := priority[kinds[i]]
		pj, okJ := priority[kinds[j]]
		if okI && okJ && pi != pj {
			return pi < pj
		}
		if okI != okJ {
			return okI
		}
		return kinds[i] < kinds[j]
	})

	for _, k := range kinds {
		b.WriteString(fmt.Sprintf("### %s\n\n", k))
		items := byKind[k]
		for _, m := range items {
			entPart := ""
			if m.EntityName != "" {
				entPart = fmt.Sprintf("**%s**: ", m.EntityName)
			}
			tagPart := ""
			if len(m.Tags) > 0 {
				tagPart = " _(" + strings.Join(m.Tags, ", ") + ")_"
			}
			b.WriteString(fmt.Sprintf("- %s%s%s\n", entPart, m.Content, tagPart))
		}
		b.WriteString("\n")
	}
}

func writeRelationsList(b *strings.Builder, relations []Relation, entityByID map[string]Entity) {
	if len(relations) == 0 {
		b.WriteString("_No active relations._\n\n")
		return
	}
	for _, r := range relations {
		from := r.FromEntity
		if e, ok := entityByID[r.FromEntity]; ok {
			from = e.Name
		}
		to := r.ToEntity
		if e, ok := entityByID[r.ToEntity]; ok {
			to = e.Name
		}
		b.WriteString(fmt.Sprintf("- **%s** — `%s` → **%s**\n", from, r.RelationType, to))
	}
	b.WriteString("\n")
}

func slugifyScope(scope string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(scope)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "scope"
	}
	return out
}

func assignScopeSlugs(scopes []string) map[string]string {
	counts := make(map[string]int, len(scopes))
	base := make(map[string]string, len(scopes))
	for _, sc := range scopes {
		sl := slugifyScope(sc)
		base[sc] = sl
		counts[sl]++
	}
	out := make(map[string]string, len(scopes))
	for _, sc := range scopes {
		sl := base[sc]
		if counts[sl] > 1 {
			sum := sha256.Sum256([]byte(sc))
			sl = sl + "-" + hex.EncodeToString(sum[:4])
		}
		out[sc] = sl
	}
	return out
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mem-export-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
