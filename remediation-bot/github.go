package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type GitHubClient struct {
	token      string
	httpClient *http.Client
}

type GitHubUser struct {
	Login string `json:"login"`
}

type GitHubRepository struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

func newGitHubClient() (*GitHubClient, error) {
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if token == "" {
		return nil, fmt.Errorf("GITHUB_TOKEN environment variable is not set")
	}

	return &GitHubClient{
		token: token,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}, nil
}

func (c *GitHubClient) get(endpoint string, result any) error {
	req, err := http.NewRequest(http.MethodGet,
		"https://api.github.com"+endpoint, nil)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GitHub API returned HTTP %d: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		return fmt.Errorf("failed to decode GitHub response: %w", err)
	}

	return nil
}

func (c *GitHubClient) CheckConnection(owner, repo string) error {
	var user GitHubUser
	if err := c.get("/user", &user); err != nil {
		return fmt.Errorf("authentication check failed: %w", err)
	}

	fmt.Println("GitHub authentication successful.")
	fmt.Printf("Authenticated account: %s\n", user.Login)

	var repository GitHubRepository
	endpoint := fmt.Sprintf("/repos/%s/%s", owner, repo)

	if err := c.get(endpoint, &repository); err != nil {
		return fmt.Errorf("repository access check failed: %w", err)
	}

	fmt.Println("Repository access successful.")
	fmt.Printf("Repository: %s\n", repository.FullName)
	fmt.Printf("Default branch: %s\n", repository.DefaultBranch)
	fmt.Printf("Private repository: %t\n", repository.Private)

	return nil
}

// GetBranchSHA retrieves the latest commit SHA of a branch.
func (c *GitHubClient) GetBranchSHA(owner, repo, branch string) (string, error) {
	endpoint := fmt.Sprintf(
		"/repos/%s/%s/git/ref/heads/%s",
		owner,
		repo,
		strings.ReplaceAll(branch, "/", "%2F"),
	)

	var result struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}

	if err := c.get(endpoint, &result); err != nil {
		return "", fmt.Errorf("failed to retrieve branch: %w", err)
	}

	return result.Object.SHA, nil
}

// CreateBranch creates a new branch from an existing commit SHA.
func (c *GitHubClient) CreateBranch(owner, repo, branch, sha string) error {
	payload := struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	}{
		Ref: "refs/heads/" + branch,
		SHA: sha,
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("https://api.github.com/repos/%s/%s/git/refs", owner, repo),
		strings.NewReader(string(data)),
	)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("branch creation request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("branch creation failed (HTTP %d): %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return nil
}

// doJSON sends a JSON request to the GitHub REST API.
func (c *GitHubClient) doJSON(method, endpoint string, payload any, result any) error {
	var body io.Reader

	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}

	req, err := http.NewRequest(
		method,
		"https://api.github.com"+endpoint,
		body,
	)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf(
			"GitHub API HTTP %d: %s",
			resp.StatusCode,
			strings.TrimSpace(string(data)),
		)
	}

	if result != nil {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			return err
		}
	}

	return nil
}

type GitHubTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

type GitHubPullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

// PublishFiles publishes only explicitly supplied files from the current run.
func (c *GitHubClient) PublishFiles(
	owner, repo, baseBranch, newBranch string,
	files []string, outputRoot, destinationDir, title, description string,
) error {
	repository := fmt.Sprintf("/repos/%s/%s", owner, repo)

	cleanDestination := filepath.Clean(destinationDir)
	if filepath.IsAbs(cleanDestination) ||
		cleanDestination == "." ||
		cleanDestination == ".." ||
		strings.HasPrefix(cleanDestination, ".."+string(filepath.Separator)) ||
		strings.Contains(destinationDir, `\`) {
		return fmt.Errorf("invalid repository destination directory")
	}
	if len(files) == 0 {
		return fmt.Errorf("no current-run files supplied for publishing")
	}

	// Validate and read every file before making any GitHub changes.
	rootAbs, err := filepath.Abs(outputRoot)
	if err != nil {
		return fmt.Errorf("invalid output directory: %w", err)
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return fmt.Errorf("cannot resolve output directory: %w", err)
	}

	type publishFile struct {
		path    string
		content []byte
	}
	prepared := make([]publishFile, 0, len(files))
	seen := make(map[string]bool)

	for _, file := range files {
		info, err := os.Lstat(file)
		if err != nil {
			return fmt.Errorf("cannot inspect generated file %q: %w", file, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to publish non-regular file: %s", file)
		}

		fileAbs, err := filepath.Abs(file)
		if err != nil {
			return fmt.Errorf("invalid generated file path %q: %w", file, err)
		}
		fileReal, err := filepath.EvalSymlinks(fileAbs)
		if err != nil {
			return fmt.Errorf("cannot resolve generated file %q: %w", file, err)
		}

		rel, err := filepath.Rel(rootReal, fileReal)
		if err != nil || rel == "." || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("generated file is outside output directory: %s", file)
		}

		filename := filepath.Base(fileReal)
		if filename == "." || filename == string(filepath.Separator) {
			return fmt.Errorf("invalid generated filename: %s", file)
		}

		repoPath := filepath.ToSlash(filepath.Join(cleanDestination, filename))
		if seen[repoPath] {
			return fmt.Errorf("duplicate repository destination: %s", repoPath)
		}
		seen[repoPath] = true

		content, err := os.ReadFile(fileReal)
		if err != nil {
			return fmt.Errorf("cannot read generated file %q: %w", file, err)
		}
		prepared = append(prepared, publishFile{
			path:    repoPath,
			content: content,
		})
	}

	baseSHA, err := c.GetBranchSHA(owner, repo, baseBranch)
	if err != nil {
		return err
	}

	if err := c.CreateBranch(owner, repo, newBranch, baseSHA); err != nil {
		return fmt.Errorf("could not create remediation branch: %w", err)
	}
	fmt.Println("Created branch:", newBranch)

	var baseCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}

	if err := c.doJSON(
		http.MethodGet,
		repository+"/git/commits/"+baseSHA,
		nil,
		&baseCommit,
	); err != nil {
		return err
	}

	var entries []GitHubTreeEntry

	for _, file := range prepared {
		var blob struct {
			SHA string `json:"sha"`
		}
		if err := c.doJSON(
			http.MethodPost,
			repository+"/git/blobs",
			map[string]string{
				"content":  string(file.content),
				"encoding": "utf-8",
			},
			&blob,
		); err != nil {
			return fmt.Errorf("uploading %s failed: %w", filepath.Base(file.path), err)
		}

		entries = append(entries, GitHubTreeEntry{
			Path: file.path,
			Mode: "100644",
			Type: "blob",
			SHA:  blob.SHA,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	var newTree struct {
		SHA string `json:"sha"`
	}
	if err := c.doJSON(
		http.MethodPost,
		repository+"/git/trees",
		map[string]any{
			"base_tree": baseCommit.Tree.SHA,
			"tree":      entries,
		},
		&newTree,
	); err != nil {
		return err
	}

	var commit struct {
		SHA string `json:"sha"`
	}
	if err := c.doJSON(
		http.MethodPost,
		repository+"/git/commits",
		map[string]any{
			"message": "Add automated TLS remediation configurations",
			"tree":    newTree.SHA,
			"parents": []string{baseSHA},
		},
		&commit,
	); err != nil {
		return err
	}

	if err := c.doJSON(
		http.MethodPatch,
		repository+"/git/refs/heads/"+url.PathEscape(newBranch),
		map[string]any{
			"sha":   commit.SHA,
			"force": false,
		},
		nil,
	); err != nil {
		return err
	}

	fmt.Printf("Created commit: %s\n", commit.SHA)
	fmt.Printf("Uploaded current-run files: %d\n", len(entries))

	var pr GitHubPullRequest
	if err := c.doJSON(
		http.MethodPost,
		repository+"/pulls",
		map[string]string{
			"title": title,
			"head":  newBranch,
			"base":  baseBranch,
			"body":  description,
		},
		&pr,
	); err != nil {
		return fmt.Errorf("commit succeeded, but PR creation failed: %w", err)
	}

	fmt.Printf("Pull request #%d created: %s\n", pr.Number, pr.HTMLURL)
	return nil
}
