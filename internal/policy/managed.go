package policy

// ManagedAllowedHosts returns the host allowlist for a Managed Agents environment.
// Path-restricted rules require an egress gateway and are excluded.
func (p Policy) ManagedAllowedHosts(role Role) []string {
	hosts := []string{}
	seen := make(map[string]bool)
	for _, rule := range role.Egress {
		for _, host := range p.Egress[rule].AllowedHosts {
			if !seen[host] {
				hosts = append(hosts, host)
				seen[host] = true
			}
		}
	}
	return hosts
}
