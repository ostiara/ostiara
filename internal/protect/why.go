package protect

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// WhyAllowed says why a direct exec into podNS may have got through, from what the cluster
// shows now, which can differ from when it happened: the namespace isn't enforced, or
// break-glass is open. "" if neither can be read.
func WhyAllowed(ctx context.Context, c kubernetes.Interface, ownNS, podNS string) string {
	ns, err := c.CoreV1().Namespaces().Get(ctx, podNS, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	if ns.Labels[EnforceLabel] != "true" {
		return podNS + " isn't enforced (no " + EnforceLabel + "=true label), so nothing blocked it."
	}
	cm, err := c.CoreV1().ConfigMaps(ownNS).Get(ctx, ParamsName, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	if open := Exempt(cm); open != "" {
		return "Break-glass is open for " + open + "."
	}
	return podNS + " is enforced and break-glass is closed now: it was open at the time (see the break-glass alerts), or ostiara's admission policy didn't stop it."
}
