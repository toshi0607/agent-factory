// Package recordservice registers the services supported by the recording tools.
package recordservice

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	_ "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	_ "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"

	_ "github.com/toshi0607/agent-factory/internal/harness" // Register the pseudo-RPC descriptors.
)

const (
	SecretManager = "google.cloud.secretmanager.v1.SecretManagerService"
	CloudTasks    = "google.cloud.tasks.v2.CloudTasks"
)

// Service describes a corpus service and the resources its recorder sweeps.
type Service struct {
	Proto, Host, Version, Module string
	List, Delete                 string
	Collection                   string
	Regional                     bool
	// A Cloud Tasks name filter is a substring match, so its results can
	// also include queues whose IDs do not start with the run prefix.
	SubstringFilter bool
	// Deliveries marks a service that sends HTTP requests on its own. Its
	// scenarios may use the harness steps, ${RECEIVER} and ${NOW+<duration>},
	// replay runs its emulator on a virtual clock, and its handlers must not
	// use the real clock or the network directly.
	Deliveries bool

	Create, Upsert, Body string
	CreateID             string // Field holding a separate ID when the create request composes the name.
}

var services = map[string]Service{
	"secretmanager": {
		Proto: SecretManager, Host: "secretmanager.googleapis.com", Version: "v1", Module: "cloud.google.com/go/secretmanager",
		List: "ListSecrets", Delete: "DeleteSecret", Collection: "secrets",
		Create: "CreateSecret", Body: "secret", CreateID: "secret_id",
	},
	"cloudtasks": {
		Proto: CloudTasks, Host: "cloudtasks.googleapis.com", Version: "v2", Module: "cloud.google.com/go/cloudtasks",
		List: "ListQueues", Delete: "DeleteQueue", Collection: "queues", Regional: true,
		SubstringFilter: true, Deliveries: true, Create: "CreateQueue", Upsert: "UpdateQueue", Body: "queue",
	},
}

// Lookup returns the entry for a corpus directory.
func Lookup(directory string) Service { return services[directory] }

// DeliveryDirectories returns the corpus directories of services with Deliveries set.
func DeliveryDirectories() []string {
	var out []string
	for _, dir := range slices.Sorted(maps.Keys(services)) {
		if services[dir].Deliveries {
			out = append(out, dir)
		}
	}
	return out
}

// Services returns the registered services in directory order.
func Services() []Service {
	out := make([]Service, 0, len(services))
	for _, dir := range slices.Sorted(maps.Keys(services)) {
		out = append(out, services[dir])
	}
	return out
}

func (s Service) RPC(method string) string { return s.Proto + "/" + method }

func (s Service) Creates(rpc string) bool {
	return rpc == s.RPC(s.Create) || (s.Upsert != "" && rpc == s.RPC(s.Upsert))
}

// ByProto looks up a service by its fully qualified protobuf name.
func ByProto(name string) Service {
	for _, service := range services {
		if service.Proto == name {
			return service
		}
	}
	return Service{}
}

// ByHost looks up a service by its API host, as Cloud Audit Logs names it.
func ByHost(host string) Service {
	for _, service := range services {
		if service.Host == host {
			return service
		}
	}
	return Service{}
}

// ResourceID extracts the ID of a direct child of parent in this collection.
func (s Service) ResourceID(name, parent string) string {
	id, ok := strings.CutPrefix(name, parent+"/"+s.Collection+"/")
	if !ok || strings.Contains(id, "/") {
		return ""
	}
	return id
}

var locationID = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// Parent takes a project or location parent, possibly followed by a resource,
// and returns the list scope. The location must be literal to reserve the sweep.
func (s Service) Parent(name, project string) string {
	root := "projects/" + project
	rest, ok := strings.CutPrefix(name, root)
	if !ok {
		return ""
	}
	if !s.Regional {
		if rest == "" || strings.HasPrefix(rest, "/") {
			return root
		}
		return ""
	}
	rest, ok = strings.CutPrefix(rest, "/locations/")
	location, _, _ := strings.Cut(rest, "/")
	if !ok || !locationID.MatchString(location) {
		return ""
	}
	return root + "/locations/" + location
}
