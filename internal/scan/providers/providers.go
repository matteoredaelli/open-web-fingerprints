// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package providers says which cloud or hosting platform a detected technology belongs to, so
// that a site can be counted under the platform it shows signs of (an S3 bucket, a Vercel
// header, an Azure Front Door name).
//
// A provider here is the company or platform that runs or serves applications: an IaaS or PaaS,
// or a static host. A reverse proxy or CDN that sits in front of any origin (Cloudflare's CDN,
// Fastly, Akamai, Imperva) is not a provider and is left out, because it says nothing about where
// the application runs. Shared web hosts and managed WordPress hosts are left out too.
//
// The list is fixed and reviewed by hand: a technology is in it only when its name says whose
// product it is. The signals are observations. A site that shows a provider's signal may run
// elsewhere behind it.
package providers

import (
	"slices"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Provider is a platform and the registry slugs of the technologies that belong to it.
type Provider struct {
	Name  string
	Slugs []string
}

var catalogue = []Provider{
	{"Amazon Web Services", []string{
		"amazon-web-services", "amazon-s3", "amazon-cloudfront", "amazon-alb", "amazon-elb",
		"amazon-ec2", "amazon-ec2-server", "amazon-ecs", "amazon-ecs-sample-app-default-page", "amazon-efs",
		"aws-ec2", "aws-elastic-beanstalk", "aws-elastic-load-balancer", "elastic-load-balancing",
		"elastic-load-balancer", "amazonelasticloadbalancer",
	}},
	{"Microsoft Azure", []string{
		"azure", "azure-cdn", "azure-front-door", "azure-application-gateway", "azure-edge-network",
		"azure-kubernetes-service", "azure-container-instance-default-page", "azure-function-app-default-page",
		"windows-azure",
	}},
	{"Google Cloud", []string{
		"google-cloud", "google-cloud-cdn", "google-cloud-load-balancing", "google-app-engine",
		"google-cloud-storage", "google-cloud-run-default-page", "firebase-hosting",
	}},
	{"Alibaba Cloud", []string{"alibaba-aliyun", "alibaba-cloud-object-storage-service"}},
	{"Tencent Cloud", []string{"tencent-cloud"}},
	{"Yandex Cloud", []string{"yandex-cloud"}},
	{"DigitalOcean", []string{"digitalocean", "digitalocean-spaces"}},
	{"Hetzner", []string{"hetzner", "hetzner-cloud"}},
	{"OVHcloud", []string{"ovhcloud"}},
	{"Vultr", []string{"vultr"}},
	{"Vercel", []string{"vercel", "vercel-edge-network"}},
	{"Netlify", []string{"netlify"}},
	{"GitHub", []string{"github-pages"}},
	{"GitLab", []string{"gitlab-pages"}},
	{"Cloudflare Pages and Workers", []string{"cloudflare-pages", "cloudflare-pages-2", "cloudflare-workers"}},
	{"Heroku", []string{"heroku"}},
	{"Render", []string{"render"}},
	{"Fly.io", []string{"fly-io"}},
	{"Railway", []string{"railway", "railway-2"}},
	{"Deno Deploy", []string{"deno-deploy"}},
	{"Platform.sh", []string{"platform-sh"}},
	{"PythonAnywhere", []string{"pythonanywhere"}},
}

// bySlug maps each registry slug to its provider name.
var bySlug = func() map[string]string {
	m := map[string]string{}
	for _, p := range catalogue {
		for _, s := range p.Slugs {
			m[s] = p.Name
		}
	}
	return m
}()

// Of gives the provider of a technology slug, and whether the technology belongs to one.
func Of(slug string) (string, bool) {
	name, ok := bySlug[slug]
	return name, ok
}

// Counts says whether a detected technology is evidence that a site runs on its provider. A
// technology with no evidence recorded counts: there is nothing to judge. Otherwise it counts
// when at least one of its observations is not weak. The weak ones say something about a page
// or a network path, not about the origin:
//   - a DNS record (NS or CNAME): where the name is served from, not where the application runs;
//   - a Content-Security-Policy header: the hosts the page is allowed to load files from;
//   - a Via or X-Cache header: a cache or proxy that answered in front of the origin;
//   - a Server header of a CDN technology: the same, under its own name.
func Counts(categories []string, ev []scan.Evidence) bool {
	if len(ev) == 0 {
		return true
	}
	for _, e := range ev {
		if !weak(categories, e) {
			return true
		}
	}
	return false
}

func weak(categories []string, e scan.Evidence) bool {
	if e.Observation == "dns_record" {
		return true
	}
	if e.Observation != "http_header" {
		return false
	}
	h := strings.ToLower(e.Target)
	switch {
	case strings.HasPrefix(h, "content-security-policy"), h == "via", h == "x-cache":
		return true
	case h == "server":
		return slices.Contains(categories, "CDN")
	}
	return false
}

// Catalogue returns the providers and their slugs, in the order they are defined. The result is
// a copy: changing it does not change the catalogue.
func Catalogue() []Provider {
	out := make([]Provider, len(catalogue))
	for i, p := range catalogue {
		out[i] = Provider{Name: p.Name, Slugs: append([]string(nil), p.Slugs...)}
	}
	return out
}
