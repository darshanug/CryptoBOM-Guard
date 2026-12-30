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

// PublishDirectory creates a branch, commits generated files,
// and opens a pull request against the base branch.
func (c *GitHubClient) PublishDirectory(
	owner, repo, baseBranch, newBranch, directory, title, description string,
) error {
	repository := fmt.Sprintf("/repos/%s/%s", owner, repo)

	// 1. Get the base branch commit.
	baseSHA, err := c.GetBranchSHA(owner, repo, baseBranch)
	if err != nil {
		return err
	}

	// 2. Create a new remediation branch.
	if err := c.CreateBranch(owner, repo, newBranch, baseSHA); err != nil {
		return fmt.Errorf("could not create remediation branch: %w", err)
	}
	fmt.Println("Created branch:", newBranch)

	// 3. Get the base commit's tree.
	var baseCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}

	err = c.doJSON(
		http.MethodGet,
		repository+"/git/commits/"+baseSHA,
		nil,
		&baseCommit,
	)
	if err != nil {
		return err
	}

	// 4. Read generated files and create Git blobs.
	var entries []GitHubTreeEntry

	err = filepath.WalkDir(directory, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unsupported generated file: %s", path)
		}

		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		relative, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}

		var blob struct {
			SHA string `json:"sha"`
		}

		err = c.doJSON(
			http.MethodPost,
			repository+"/git/blobs",
			map[string]string{
				"content":  string(content),
				"encoding": "utf-8",
			},
			&blob,
		)
		if err != nil {
			return err
		}

		entries = append(entries, GitHubTreeEntry{
			Path: filepath.ToSlash(relative),
			Mode: "100644",
			Type: "blob",
			SHA:  blob.SHA,
		})

		return nil
	})
	if err != nil {
		return fmt.Errorf("file upload failed: %w", err)
	}

	if len(entries) == 0 {
		return fmt.Errorf("no generated files found in %s", directory)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	// 5. Create one Git tree containing all generated files.
	var newTree struct {
		SHA string `json:"sha"`
	}

	err = c.doJSON(
		http.MethodPost,
		repository+"/git/trees",
		map[string]any{
			"base_tree": baseCommit.Tree.SHA,
			"tree":      entries,
		},
		&newTree,
	)
	if err != nil {
		return err
	}

	// 6. Create one commit.
	var commit struct {
		SHA string `json:"sha"`
	}

	err = c.doJSON(
		http.MethodPost,
		repository+"/git/commits",
		map[string]any{
			"message": "Add automated TLS remediation configurations",
			"tree":    newTree.SHA,
			"parents": []string{baseSHA},
		},
		&commit,
	)
	if err != nil {
		return err
	}

	// 7. Update the remediation branch to point to the commit.
	err = c.doJSON(
		http.MethodPatch,
		repository+"/git/refs/heads/"+url.PathEscape(newBranch),
		map[string]any{
			"sha":   commit.SHA,
			"force": false,
		},
		nil,
	)
	if err != nil {
		return err
	}

	fmt.Printf("Created commit: %s\n", commit.SHA)
	fmt.Printf("Uploaded files: %d\n", len(entries))

	// 8. Open a pull request.
	var pr GitHubPullRequest

	err = c.doJSON(
		http.MethodPost,
		repository+"/pulls",
		map[string]string{
			"title": title,
			"head":  newBranch,
			"base":  baseBranch,
			"body":  description,
		},
		&pr,
	)
	if err != nil {
		return fmt.Errorf("commit succeeded, but PR creation failed: %w", err)
	}

	fmt.Printf("Pull request #%d created: %s\n", pr.Number, pr.HTMLURL)
	return nil
}
