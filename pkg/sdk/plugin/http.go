package plugin

import (
	"fmt"
	"net/http"
)

// httpMatch represents an endpoint that claims it can handle a request
type httpMatch struct {
	owner         string
	collisionOnly bool
	handler       http.Handler
	request       *http.Request
}

func (n *Network) RegisterHTTP(mux *http.ServeMux) error {
	if err := n.Validate(); err != nil {
		return err
	}

	// let endpoints register any static routes they need before setting up
	// dynamic routing. these routes are registered directly on the shared mux
	for _, endpoint := range n.HTTP {
		if endpoint.Register == nil {
			continue
		}
		if err := endpoint.Register(mux); err != nil {
			return fmt.Errorf("register %s: %w", endpoint.Name, err)
		}
	}

	// each dynamic pattern gets its own ServeMux so overlapping patterns
	// can be evaluated independently. a single ServeMux would otherwise
	// choose the most specific route and hide other potential owners
	patterns := map[string]bool{}
	matchers := make([]*http.ServeMux, 0, len(n.HTTP))
	for _, endpoint := range n.HTTP {
		// endpoints can share an owner even if they have different names
		// without an explicit owner, the endpoint name identifies it
		owner := endpoint.Owner
		if owner == "" {
			owner = endpoint.Name
		}

		for _, pattern := range endpoint.Patterns {
			matcher := http.NewServeMux()
			patterns[pattern] = true

			// matching a route doesn't mean we should serve it yet
			// first, ask the endpoint to resolve the resource named in
			// the URL and record whether it has a handler for that resource
			matcher.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
				recorder, ok := w.(*httpResolver)
				if !ok {
					http.Error(w, "invalid route resolver", http.StatusInternalServerError)
					return
				}
				handler, err := endpoint.Resolve(r.Context(), r.PathValue("name"))
				if err != nil {
					recorder.err = err
					return
				}

				// an endpoint may match through multiple patterns, but it
				// should only claim a given resource once. other endpoints
				// still get a chance to claim that same resource
				if handler != nil && !recorder.seen[endpoint.Name+"\x00"+r.PathValue("name")] {
					recorder.seen[endpoint.Name+"\x00"+r.PathValue("name")] = true
					recorder.matches = append(recorder.matches, httpMatch{
						owner:         owner,
						collisionOnly: endpoint.CollisionOnly,
						handler:       handler,
						request:       r,
					})
				}
			})
			matchers = append(matchers, matcher)
		}
	}

	// all dynamic patterns share this dispatcher. it checks every possible
	// endpoint before deciding which handler, if any, owns the request
	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		found := &httpResolver{seen: map[string]bool{}}

		for _, matcher := range matchers {
			// clone the request because ServeMux populates path parameters
			// such as {name}
			request := r.Clone(r.Context())
			if _, pattern := matcher.Handler(request); pattern != "" {
				matcher.ServeHTTP(found, request)
			}
		}

		if found.err != nil {
			http.Error(w, "HTTP configuration unavailable", http.StatusServiceUnavailable)
			return
		}

		// regular endpoints are candidates to actually serve the request
		var handlers []httpMatch
		for _, match := range found.matches {
			if !match.collisionOnly {
				handlers = append(handlers, match)
			}
		}

		// start with the regular handlers
		effective := append([]httpMatch(nil), handlers...)
		for _, claim := range found.matches {
			if claim.collisionOnly {
				for _, match := range handlers {
					if match.owner != claim.owner {
						effective = append(effective, claim)
						break
					}
				}
			}
		}
		found.matches = effective

		// More than one effective claim means ownership is ambiguous
		if len(found.matches) > 1 {
			http.Error(w, "ambiguous HTTP ownership", http.StatusConflict)
			return
		}

		if len(found.matches) == 0 {
			http.NotFound(w, r)
			return
		}

		// exactly one owner remains
		found.matches[0].handler.ServeHTTP(w, found.matches[0].request)
	})

	for pattern := range patterns {
		mux.Handle(pattern, dispatch)
	}
	return nil
}

type httpResolver struct {
	seen    map[string]bool
	matches []httpMatch
	err     error
}

func (*httpResolver) Header() http.Header         { return http.Header{} }
func (*httpResolver) Write(p []byte) (int, error) { return len(p), nil }
func (*httpResolver) WriteHeader(int)             {}
