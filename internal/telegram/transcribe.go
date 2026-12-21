package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

const (
	maxVoiceBytes           = 20 * 1024 * 1024
	maxTranscribeRespBytes  = 2 << 20
	transcribeRequestBudget = 60 * time.Second
)

var (
	errTranscriptionDisabled = errors.New("voice transcription is disabled in node.yaml")
	errTranscriptionNoAPIKey = errors.New("voice transcription api_key_file is not configured or unreadable")
)

func readSecretFile(path string) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return "", errors.New("secret file path is empty")
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", errors.New("secret file is empty")
	}
	return val, nil
}

// sanitizeAudioFilename maps Telegram voice/audio extensions and MIME types to
// strict Whisper-accepted extensions (notably normalizing Telegram's .oga to .ogg).
func sanitizeAudioFilename(remotePath, mimeType string) string {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(remotePath)))
	switch ext {
	case ".oga", ".ogg":
		return "voice.ogg"
	case ".opus":
		return "voice.opus"
	case ".mp3", ".mpeg", ".mpga":
		return "voice" + ext
	case ".m4a", ".mp4":
		return "voice" + ext
	case ".wav":
		return "voice.wav"
	case ".webm":
		return "voice.webm"
	case ".flac":
		return "voice.flac"
	}

	mt := strings.ToLower(strings.TrimSpace(mimeType))
	switch {
	case strings.Contains(mt, "ogg"), strings.Contains(mt, "opus"):
		return "voice.ogg"
	case strings.Contains(mt, "mpeg"), strings.Contains(mt, "mp3"):
		return "voice.mp3"
	case strings.Contains(mt, "mp4"), strings.Contains(mt, "m4a"):
		return "voice.m4a"
	case strings.Contains(mt, "wav"):
		return "voice.wav"
	case strings.Contains(mt, "webm"):
		return "voice.webm"
	case strings.Contains(mt, "flac"):
		return "voice.flac"
	default:
		return "voice.ogg"
	}
}

func transcribeAudio(
	ctx context.Context,
	client *http.Client,
	cfg config.TelegramTranscriptionConfig,
	remotePath string,
	mimeType string,
	audioData []byte,
) (string, error) {
	if !cfg.Enabled {
		return "", errTranscriptionDisabled
	}
	apiKey, err := readSecretFile(cfg.APIKeyFile)
	if err != nil {
		return "", errTranscriptionNoAPIKey
	}
	if len(audioData) == 0 {
		return "", errors.New("voice note payload is empty")
	}
	if len(audioData) > maxVoiceBytes {
		return "", fmt.Errorf("voice note exceeds %d MiB limit", maxVoiceBytes/(1024*1024))
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://api.groq.com/openai/v1"
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = "whisper-large-v3-turbo"
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", sanitizeAudioFilename(remotePath, mimeType))
	if err != nil {
		return "", fmt.Errorf("prepare transcription form: %w", err)
	}
	if _, err := part.Write(audioData); err != nil {
		return "", fmt.Errorf("write audio form data: %w", err)
	}
	if err := mw.WriteField("model", model); err != nil {
		return "", fmt.Errorf("write model field: %w", err)
	}
	if lang := strings.TrimSpace(cfg.Language); lang != "" {
		if err := mw.WriteField("language", lang); err != nil {
			return "", fmt.Errorf("write language field: %w", err)
		}
	}
	if err := mw.WriteField("response_format", "json"); err != nil {
		return "", fmt.Errorf("write response_format field: %w", err)
	}
	if err := mw.Close(); err != nil {
		return "", fmt.Errorf("close multipart writer: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, transcribeRequestBudget)
	defer cancel()

	endpoint := baseURL + "/audio/transcriptions"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, &body)
	if err != nil {
		return "", redactError(err, apiKey)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("transcription request failed: %w", redactError(err, apiKey))
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxTranscribeRespBytes))
	if err != nil {
		return "", fmt.Errorf("read transcription response: %w", redactError(err, apiKey))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := extractSafeAPIMessage(respBytes, apiKey)
		if msg != "" {
			return "", fmt.Errorf("transcription HTTP %d: %s", resp.StatusCode, msg)
		}
		return "", fmt.Errorf("transcription HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("decode transcription response: %w", redactError(err, apiKey))
	}
	return strings.TrimSpace(parsed.Text), nil
}

func extractSafeAPIMessage(raw []byte, secrets ...string) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		if s, ok := obj["description"].(string); ok && strings.TrimSpace(s) != "" {
			return TruncateRunes(RedactSecrets(strings.TrimSpace(s), secrets...), 200)
		}
		if s, ok := obj["error"].(string); ok && strings.TrimSpace(s) != "" {
			return TruncateRunes(RedactSecrets(strings.TrimSpace(s), secrets...), 200)
		}
		if errMap, ok := obj["error"].(map[string]any); ok {
			if s, ok := errMap["message"].(string); ok && strings.TrimSpace(s) != "" {
				return TruncateRunes(RedactSecrets(strings.TrimSpace(s), secrets...), 200)
			}
		}
		if s, ok := obj["message"].(string); ok && strings.TrimSpace(s) != "" {
			return TruncateRunes(RedactSecrets(strings.TrimSpace(s), secrets...), 200)
		}
	}
	return TruncateRunes(RedactSecrets(string(trimmed), secrets...), 200)
}
