package source

import (
	"errors"
	"strings"

	"github.com/0x0034/sentinel/internal/model"
	"golang.org/x/net/html"
)

func catalogueDetailIdentity(hero *html.Node, notice model.Notice) bool {
	chips := byClass(hero, "detail-id-chips")
	if len(chips) != 1 || !matchesDetail(descendants(hero, "h1"), byClass(hero, "breadcrumb"), notice) {
		return false
	}
	// The breadcrumb may only name the CVE. Verify the AVD independently.
	found := false
	for _, button := range descendants(chips[0], "button") {
		if id := nodeText(button); avdID.MatchString(id) {
			if found || id != notice.ID {
				return false
			}
			found = true
		}
	}
	return found
}

func parseCatalogueDetail(root *html.Node) (*model.VulnerabilityDetails, error) {
	headings := map[string]string{"overview": "漏洞概述", "remediation": "修复与缓解建议", "affected": "受影响产品与版本"}
	sections := map[string]*html.Node{}
	for _, section := range byClass(root, "detail-section") {
		id := attr(section, "id")
		want, ok := headings[id]
		if !ok {
			continue
		}
		h := descendants(section, "h2")
		if sections[id] != nil || len(h) != 1 || nodeText(h[0]) != want {
			return nil, errors.New("ambiguous or changed Aliyun detail section")
		}
		sections[id] = section
	}
	if sections["overview"] == nil || sections["remediation"] == nil {
		return nil, errors.New("Aliyun catalogue detail section missing")
	}
	d := &model.VulnerabilityDetails{}
	overview := byClass(sections["overview"], "prose-text")
	if len(overview) == 1 {
		d.Description = boundedText(detailText(overview[0]), 8000)
	} else if !emptySection(sections["overview"]) {
		return nil, errors.New("Aliyun overview layout changed")
	}
	remediation := sections["remediation"]
	if !emptySection(remediation) {
		paragraphs := descendants(remediation, "p")
		if len(paragraphs) == 0 {
			return nil, errors.New("Aliyun remediation layout changed")
		}
		var lines []string
		for _, p := range paragraphs {
			lines = append(lines, detailText(p))
		}
		d.Solution = boundedText(strings.Join(lines, "\n"), 8000)
	}
	affected := sections["affected"]
	if affected != nil && emptySection(affected) {
		affected = nil
	}
	var err error
	d.AffectedSoftware, err = affectedSoftware(affected, d.Description, true)
	if err != nil {
		return nil, err
	}
	for _, card := range byClass(root, "aside-card") {
		h := descendants(card, "h2")
		if len(h) != 1 || nodeText(h[0]) != "阿里云评分" {
			continue
		}
		scores := byClass(card, "score-ring-value")
		if len(scores) != 1 || d.AliyunScore != nil {
			return nil, errors.New("ambiguous Aliyun score")
		}
		d.AliyunScore = aliyunScore(scores[0])
	}
	return d, nil
}

func emptySection(section *html.Node) bool {
	return len(byClass(section, "is-empty")) == 1 && len(descendants(section, "table")) == 0 && strings.HasSuffix(nodeText(section), " 暂无")
}
