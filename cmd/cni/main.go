/*
Copyright 2026 The Cozyplane Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Command cozyplane is the CNI plugin. A pod attaches to a VPC by annotation
// (sdn.cozystack.io/vpc = "[<owner-ns>/]<vpc>"), in any namespace; otherwise it
// joins the default (system) network. VPC attachment is default-deny: a
// VPCBinding in the pod's namespace must authorize the target VPC (the VPC's
// namespace is ownership; a VPCBinding is use). The default network uses
// host-local IPAM; a VPC pod claims an IP via a cluster-scoped Port (atomic by
// name, keyed by VNI). Either way the plugin sets up a Calico-style
// point-to-point veth and attaches the eBPF classifier.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/lllamnyp/cozyplane/api/sdn"
	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/datapath"
	"github.com/lllamnyp/cozyplane/internal/sdnref"
	localclientset "github.com/lllamnyp/cozyplane/pkg/generated/localsdn/clientset/versioned"
	sdnclientset "github.com/lllamnyp/cozyplane/pkg/generated/sdn/clientset/versioned"
)

const (
	contVethName = "eth0"
	// gwVethName is the gateway pod's second interface, carrying the VPC's
	// reserved .1 address (gateway-attach).
	gwVethName = "eth1"
)

// Annotation and label keys come from the API package so the CNI (writer) and
// the controller (reader/reaper) cannot drift.
const (
	vpcAnnotation     = sdnv1alpha1.AnnotationVPC
	gatewayAnnotation = sdnv1alpha1.AnnotationGatewayFor
	labelVPC          = sdnv1alpha1.LabelVPC
	labelVPCNamespace = sdnv1alpha1.LabelVPCNamespace
	labelPodNS        = sdnv1alpha1.LabelPodNamespace
	labelPodName      = sdnv1alpha1.LabelPodName
	labelPodUID       = sdnv1alpha1.LabelPodUID
)

// linkLocalGW is the on-link next hop installed in every pod, answered by the
// host-side veth via proxy_arp (Calico-style point-to-point veth). linkLocalGWv6
// is its IPv6 counterpart for v6 VPC pods, answered via proxy_ndp.
var (
	linkLocalGW   = net.IPv4(169, 254, 1, 1)
	linkLocalGWv6 = net.ParseIP("fe80::1")
)

// isV6 reports whether ip is an IPv6 address (not a v4 or v4-in-v6).
func isV6(ip net.IP) bool { return ip.To4() == nil }

// cidrIsV6 reports whether a CIDR string is IPv6.
func cidrIsV6(cidr string) (bool, error) {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return false, fmt.Errorf("parse CIDR %q: %w", cidr, err)
	}
	return isV6(ip), nil
}

// hostMask returns the host-route mask for ip's family (/32 or /128).
func hostMask(ip net.IP) net.IPMask {
	if isV6(ip) {
		return net.CIDRMask(128, 128)
	}
	return net.CIDRMask(32, 32)
}

// podGateway returns the on-link next hop for a pod IP of ip's family.
func podGateway(ip net.IP) net.IP {
	if isV6(ip) {
		return linkLocalGWv6
	}
	return linkLocalGW
}

// NetConf is the plugin configuration.
type NetConf struct {
	types.NetConf
	MTU int `json:"mtu,omitempty"`
}

// k8sArgs are the Kubernetes-specific CNI_ARGS passed by kubelet.
type k8sArgs struct {
	types.CommonArgs
	K8S_POD_NAMESPACE types.UnmarshallableString //nolint:revive,stylecheck
	K8S_POD_NAME      types.UnmarshallableString //nolint:revive,stylecheck
	K8S_POD_UID       types.UnmarshallableString //nolint:revive,stylecheck
}

func main() {
	skel.PluginMainFuncs(skel.CNIFuncs{
		Add:   cmdAdd,
		Del:   cmdDel,
		Check: cmdCheck,
	}, version.All, "cozyplane CNI")
}

func loadConf(stdin []byte) (*NetConf, error) {
	conf := &NetConf{}
	if err := json.Unmarshal(stdin, conf); err != nil {
		return nil, fmt.Errorf("parse network config: %w", err)
	}
	return conf, nil
}

func podIdentity(args *skel.CmdArgs) (namespace, name, uid string, err error) {
	k8s := k8sArgs{}
	if err := types.LoadArgs(args.Args, &k8s); err != nil {
		return "", "", "", err
	}
	return string(k8s.K8S_POD_NAMESPACE), string(k8s.K8S_POD_NAME), string(k8s.K8S_POD_UID), nil
}

// The plugin runs inside kubelet's pod-sandbox call, so every API round trip
// it makes is time the pod spends in ContainerCreating. Left unbounded — which
// is what context.TODO() and a default rest.Config mean — an unreachable or
// wedged apiserver hangs CNI ADD until the container runtime gives up on the
// whole sandbox, and the failure surfaces as an opaque runtime timeout rather
// than "cozyplane could not reach the API".
//
// Two bounds, because one is not enough: apiRequestTimeout caps a single round
// trip (rest.Config.Timeout, so it covers every client-go call, retries
// included), and opTimeout caps the whole ADD/DEL, so a long tail of
// individually-timely calls cannot add up past the runtime's patience either.
const (
	apiRequestTimeout = 10 * time.Second
	opTimeout         = 30 * time.Second
	cleanupTimeout    = 5 * time.Second
)

// operationContext bounds one CNI invocation's API work.
func operationContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), opTimeout)
}

// cleanupContext derives a short-lived context for rollback work — releasing a
// Port or a FabricIP claim after a failed ADD. It deliberately drops the
// parent's cancellation (context.WithoutCancel): the commonest reason we are
// rolling back is that the operation context EXPIRED, and reusing it would fail
// the release instantly and leak the very claim the rollback exists to return.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

func sdnClient() (sdnclientset.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", datapath.PluginKubeconfig)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = apiRequestTimeout
	return sdnclientset.NewForConfig(cfg)
}

func coreClient() (kubernetes.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", datapath.PluginKubeconfig)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = apiRequestTimeout
	return kubernetes.NewForConfig(cfg)
}

func cmdAdd(args *skel.CmdArgs) error {
	ctx, cancel := operationContext()
	defer cancel()

	conf, err := loadConf(args.StdinData)
	if err != nil {
		return err
	}
	podNS, podName, podUID, err := podIdentity(args)
	if err != nil {
		return err
	}

	// The pod's annotations choose its networks; an unreadable pod fails ADD rather than landing on the default network.
	vpcAnno, gwAnno, claimName, podGroups, routeTable := "", "", "", "", ""
	var selections []networkSelection
	secondaryClaims := ""
	if podNS != "" && podName != "" {
		core, err := coreClient()
		if err != nil {
			return err
		}
		pod, err := core.CoreV1().Pods(podNS).Get(ctx, podName, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("read pod %s/%s for its network annotations: %w", podNS, podName, err)
		}
		vpcAnno = pod.Annotations[vpcAnnotation]
		gwAnno = pod.Annotations[gatewayAnnotation]
		// The pod chooses its route table (docs/vpc-egress.md §2.4).
		routeTable = pod.Annotations[sdnv1alpha1.AnnotationRouteTable]
		claimName = pod.Annotations[sdnv1alpha1.AnnotationPortClaim]
		secondaryClaims = pod.Annotations[sdnv1alpha1.AnnotationPortClaims]
		if selections, err = parseNetworkSelections(pod.Annotations[networksAnnotation], podNS); err != nil {
			return fmt.Errorf("pod %s/%s: %s: %w", podNS, podName, networksAnnotation, err)
		}
		// A pod whose SecurityGroups cannot be read is refused, not attached unfiltered.
		podGroups = pod.Annotations[sdnv1alpha1.AnnotationSecurityGroups]
		if _, err := sdnref.ParseSecurityGroups(podGroups); err != nil {
			return fmt.Errorf("pod %s/%s: %s: %w", podNS, podName, sdnv1alpha1.AnnotationSecurityGroups, err)
		}
	}

	vpcNS, vpcName, claim, err := primaryNetwork(ctx, podNS, vpcAnno, gwAnno, claimName)
	if err != nil {
		return err
	}

	// Secondary interfaces are resolved before anything is attached, so a refusal leaves nothing behind.
	var secondaries []secondaryAttachment
	var secondaryAddrs []secondaryAddr
	if len(selections) > 0 || secondaryClaims != "" {
		if gwAnno != "" {
			return fmt.Errorf("%s and %s are mutually exclusive: a gateway pod takes no secondary interfaces", networksAnnotation, gatewayAnnotation)
		}
		client, err := sdnClient()
		if err != nil {
			return fmt.Errorf("sdn client: %w", err)
		}
		if secondaries, err = resolveSecondaries(ctx, client, selections, podNS, vpcNS, vpcName, secondaryClaims); err != nil {
			return err
		}
	}
	// Secondary addresses hang off the PortClaims of the pod's interfaces.
	var parents []addrParent
	if claim != nil {
		parents = append(parents, addrParent{claim: claim, ifName: contVethName, hostVeth: hostVethNameFor(args.ContainerID), routeTable: routeTable})
	}
	for i, sec := range secondaries {
		if sec.claim != nil {
			parents = append(parents, addrParent{claim: sec.claim, ifName: sec.sel.Interface, hostVeth: datapath.SecondaryVethName(args.ContainerID, i)})
		}
	}
	if len(parents) > 0 {
		client, err := sdnClient()
		if err != nil {
			return fmt.Errorf("sdn client: %w", err)
		}
		if secondaryAddrs, err = resolveSecondaryAddrs(ctx, client, podNS, parents); err != nil {
			return err
		}
	}

	var result *current.Result
	if vpcName != "" {
		result, err = addVPC(ctx, args, conf, vpcNS, vpcName, podNS, podName, podUID, claim, podGroups, routeTable, secondaries)
	} else {
		result, err = addDefault(ctx, args, conf, claim)
		if err == nil && gwAnno != "" {
			// A gateway pod is a default-network pod with a second leg into the VPC.
			gwNS, gwName := parseVPCRef(gwAnno, podNS)
			err = addGatewayLeg(ctx, args, conf, gwNS, gwName, podNS, podName, podUID)
		}
	}
	if err != nil {
		return err
	}
	if len(secondaries) > 0 {
		if err := addSecondaries(ctx, args, conf, secondaries, podNS, podName, podUID, podGroups, result); err != nil {
			return err
		}
	}
	if len(secondaryAddrs) > 0 {
		if err := addSecondaryAddrs(ctx, args, secondaryAddrs, podNS, podName, podUID, podGroups); err != nil {
			return err
		}
	}
	return types.PrintResult(result, conf.CNIVersion)
}

// primaryNetwork resolves the pod's primary network from its annotations: the VPC it joins (empty for the default network) and its PortClaim, if any.
func primaryNetwork(ctx context.Context, podNS, vpcAnno, gwAnno, claimName string) (vpcNS, vpcName string, claim *sdnv1alpha1.PortClaim, err error) {
	if claimName == "" && vpcAnno == "" {
		return "", "", nil, nil
	}
	if gwAnno != "" {
		return "", "", nil, fmt.Errorf("%s and %s are mutually exclusive: a gateway pod lives on the default network", vpcAnnotation, gatewayAnnotation)
	}
	if vpcAnno != "" {
		vpcNS, vpcName = parseVPCRef(vpcAnno, podNS)
	}
	if claimName == "" {
		return vpcNS, vpcName, nil, nil
	}
	client, err := sdnClient()
	if err != nil {
		return "", "", nil, fmt.Errorf("sdn client: %w", err)
	}
	if claim, err = getPortClaim(ctx, client, podNS, claimName); err != nil {
		return "", "", nil, err
	}
	if claim.Spec.ParentRef != nil {
		return "", "", nil, fmt.Errorf("PortClaim %s/%s is a secondary address; a pod names the PortClaim of the interface, not of its secondary addresses", podNS, claimName)
	}
	ref := claim.Spec.VPCRef
	switch {
	case ref == nil && vpcAnno != "":
		return "", "", nil, fmt.Errorf("PortClaim %s/%s is for the default network, but the pod attaches to %s/%s",
			podNS, claimName, vpcNS, vpcName)
	case ref == nil:
		return "", "", claim, nil
	case vpcAnno == "":
		return ref.Namespace, ref.Name, claim, nil
	case ref.Namespace != vpcNS || ref.Name != vpcName:
		return "", "", nil, fmt.Errorf("PortClaim %s/%s is for VPC %s/%s, but the pod attaches to %s/%s",
			podNS, claimName, ref.Namespace, ref.Name, vpcNS, vpcName)
	}
	return vpcNS, vpcName, claim, nil
}

// parseVPCRef splits the vpc annotation value into (owner namespace, name). The
// value is "<vpc>" (owner namespace defaults to the pod's namespace) or
// "<owner-ns>/<vpc>" to reference a VPC owned by another namespace.
func parseVPCRef(anno, podNS string) (ns, name string) {
	if i := strings.IndexByte(anno, '/'); i >= 0 {
		return anno[:i], anno[i+1:]
	}
	return podNS, anno
}

// addDefault attaches the pod to the default network, with claim's address and MAC when it names a PortClaim, and returns the CNI result unprinted.
func addDefault(ctx context.Context, args *skel.CmdArgs, conf *NetConf, claim *sdnv1alpha1.PortClaim) (result *current.Result, err error) {
	state, err := datapath.LoadAgentState()
	if err != nil {
		return nil, err
	}
	mtu := cmp.Or(conf.MTU, state.MTU)

	podNS, podName, podUID, err := podIdentity(args)
	if err != nil {
		return nil, err
	}
	lc, err := localClient()
	if err != nil {
		return nil, err
	}

	if claim != nil {
		return addClaimedDefault(ctx, args, conf, lc, state, mtu, podNS, podName, podUID, claim)
	}

	// Dual-stack: one address per pool (a v4 and, dual-stack, a v6), drawn from
	// the FLAT cluster-wide pool — a pod's address has nothing to do with which
	// node it landed on. The claim is a FabricIP object: atomic by name,
	// GC-able by the controller (docs/api-groups.md).
	podIPs, err := claimFabricIPs(ctx, lc, poolFor(state), state.NodeName, podNS, podName, podUID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			// Surface a failed release in the ADD error itself: it becomes the
			// FailedCreatePodSandBox event, which is the only place an operator
			// would ever see that kubelet's retries are burning addresses.
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			if rerr := releaseFabricIPs(cctx, lc, podUID); rerr != nil {
				err = fmt.Errorf("%w (releasing the fabric IP claim also failed: %v — "+
					"the address leaks until the pod is deleted)", err, rerr)
			}
		}
	}()

	result, _, err = setupVeth(args, conf.CNIVersion, podIPs, nil, mtu, 0)
	if err != nil {
		return nil, err
	}
	return withPodIPs(result, podIPs), nil
}

// addClaimedDefault attaches the pod with its default-network PortClaim's addresses and MAC, staged without local delivery while another pod holds them.
func addClaimedDefault(ctx context.Context, args *skel.CmdArgs, conf *NetConf, lc localclientset.Interface, state *datapath.AgentState, mtu int, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim) (*current.Result, error) {
	podIPs, mac, staged, err := bindClaimFabricIPs(ctx, lc, poolFor(state), state.NodeName, podNS, podName, podUID, claim)
	if err != nil {
		return nil, err
	}
	result, _, err := setupVeth(args, conf.CNIVersion, podIPs, mac, mtu, 0)
	if err != nil {
		return nil, err
	}
	if staged {
		hv, err := netlink.LinkByName(hostVethNameFor(args.ContainerID))
		if err != nil {
			return nil, err
		}
		for _, ip := range podIPs {
			if err := datapath.DelHostRoute(hv.Attrs().Index, ip); err != nil {
				return nil, err
			}
			if err := datapath.DelLocal(0, ip); err != nil {
				return nil, err
			}
		}
	}
	return withPodIPs(result, podIPs), nil
}

// withPodIPs reports podIPs as the pod's addresses.
func withPodIPs(result *current.Result, podIPs []net.IP) *current.Result {
	result.IPs = make([]*current.IPConfig, 0, len(podIPs))
	for _, ip := range podIPs {
		result.IPs = append(result.IPs, &current.IPConfig{
			Address:   *hostIPNet(ip),
			Interface: current.Int(0),
		})
	}
	return result
}

// hostIPNet is the /32 (or /128) form of an address — a pod's fabric address is
// a host route on the node, never a subnet, now that the pool is not carved up.
func hostIPNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

// addVPC attaches the pod to a VPC using the dual-address bridge: the pod's
// interface gets the VPC (tenant) IP, while status.podIP is a unique fabric IP
// from the node pod CIDR that the bridge DNATs to the VPC IP.
func addVPC(ctx context.Context, args *skel.CmdArgs, conf *NetConf, vpcNS, vpcName, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim, podGroups, routeTable string, secondaries []secondaryAttachment) (_ *current.Result, err error) {
	client, err := sdnClient()
	if err != nil {
		return nil, fmt.Errorf("sdn client: %w", err)
	}

	// Authorization (default-deny): a VPCBinding in the pod's namespace must
	// permit attaching to this VPC. Ownership (the VPC's namespace) is not
	// enough — use is granted by a binding even within the owner's namespace.
	if err := requireVPCBinding(ctx, client, podNS, vpcNS, vpcName); err != nil {
		return nil, err
	}

	vpc, err := client.SdnV1alpha1().VPCs(vpcNS).Get(ctx, vpcName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get vpc %s/%s: %w", vpcNS, vpcName, err)
	}
	if vpc.Status.VNI == 0 {
		return nil, fmt.Errorf("vpc %s/%s is not ready (no VNI assigned yet)", vpcNS, vpcName)
	}
	if len(vpc.Spec.CIDRs) == 0 {
		return nil, fmt.Errorf("vpc %s/%s has no CIDR", vpcNS, vpcName)
	}

	state, err := datapath.LoadAgentState()
	if err != nil {
		return nil, err
	}
	mtu := cmp.Or(conf.MTU, state.MTU)

	// Fabric IP (status.podIP): the pod's underlay identity, claimed as a
	// FabricIP exactly like a default-network pod's — the underlay address is
	// the LOCAL layer's business, not the tenant plane's (docs/api-groups.md).
	// Prefer the VPC IP's family (a dual-stack node gives a v6 VPC a v6 fabric
	// IP); poolOfFamily falls back to whichever family the cluster has, since the
	// fabric IP is only the underlay handle — east-west VPC traffic keys on the
	// VPC IP.
	wantV6, err := cidrIsV6(vpc.Spec.CIDRs[0])
	if err != nil {
		return nil, fmt.Errorf("vpc CIDR: %w", err)
	}
	lc, err := localClient()
	if err != nil {
		return nil, err
	}
	fabricIPs, err := claimFabricIPs(ctx, lc, poolOfFamily(poolFor(state), wantV6),
		state.NodeName, podNS, podName, podUID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			// Surface a failed release in the ADD error itself: it becomes the
			// FailedCreatePodSandBox event, which is the only place an operator
			// would ever see that kubelet's retries are burning addresses.
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			if rerr := releaseFabricIPs(cctx, lc, podUID); rerr != nil {
				err = fmt.Errorf("%w (releasing the fabric IP claim also failed: %v — "+
					"the address leaks until the pod is deleted)", err, rerr)
			}
		}
	}()
	fabricIP := fabricIPs[0]

	// bound: the Port pre-existed, so never delete it on our error.
	vpcIP, pinnedMAC, port, bound, err := attachPort(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, claim, podGroups, routeTable)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && !bound {
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			_ = client.SdnV1alpha1().Ports().Delete(cctx, port.Name, metav1.DeleteOptions{})
		}
	}()

	// The pod interface carries the VPC IP + pinned MAC (nil for an ordinary pod);
	// tag the veth with the VPC net id.
	result, podMAC, err := setupVeth(args, conf.CNIVersion, []net.IP{vpcIP}, pinnedMAC, mtu, uint32(vpc.Status.VNI))
	if err != nil {
		return nil, err
	}

	cidrs := slices.Clone(vpc.Spec.CIDRs)
	for _, sec := range secondaries {
		cidrs = append(cidrs, sec.vpc.Spec.CIDRs...)
	}
	if err = addFabricLocalRoute(args.Netns, fabricIP, cidrs); err != nil {
		return nil, err
	}

	// R1 (docs/multitenancy.md): stamp the workload with the identity we just gave
	// it. A tenant cannot read the Port (it is cluster-scoped, and no tenant role
	// may ever include a cluster-scoped read), and status.podIP is the FABRIC IP —
	// so without this the tenant cannot discover its own VPC address at all.
	//
	// Best-effort: it is a convenience projection, not datapath state. If it fails
	// the pod still works; it just cannot tell you its own address.
	stampVPCIdentity(ctx, podNS, podName, vpcIP, podMAC)

	// Bridge: route the (unique) fabric IP to this veth and publish the
	// fabric -> {net, VPC IP} mapping; the eBPF datapath does the NAT. Both
	// families are handled — the v6 fabric bridge (bridge_forward6/reverse6)
	// mirrors the v4 one, and the fabric IP's family matches the VPC IP's.
	// The pod MAC becomes the fabric IP's permanent neighbour: the pod's
	// interface carries only the VPC IP, so nothing would ever answer ARP/NDP
	// for the fabric address — without the entry, node-originated traffic
	// (kubelet probes, the DNS resolver's replies) dies in FAILED resolution
	// before it can even reach to_pod's DNAT.
	if err = datapath.AddBridge(fabricIP.String(), vpcIP.String(), hostVethNameFor(args.ContainerID), uint32(vpc.Status.VNI), podMAC); err != nil {
		return nil, err
	}

	// A migration target stages without local delivery until cutover (docs/live-migration.md).
	if bound && port.Spec.Node != "" && port.Spec.Node != state.NodeName {
		if err = datapath.DelLocal(uint32(vpc.Status.VNI), vpcIP); err != nil {
			return nil, err
		}
	}

	// Report the fabric IP as status.podIP (host mask for its family).
	result.IPs = []*current.IPConfig{{
		Interface: current.Int(0),
		Address:   net.IPNet{IP: fabricIP, Mask: hostMask(fabricIP)},
	}}
	return result, nil
}

// addGatewayLeg gives a (default-network) gateway pod a second interface into
// the VPC, carrying the VPC's reserved .1 address. Authorization is by
// placement, not binding: the pod must live in the agent's own (system)
// namespace — where only the cozyplane controller creates pods — and the VPC
// owner must have opted in via spec.egress.natGateway. The .1 Port is claimed
// like any other (atomic by name), marked spec.gateway so agents route off-VPC
// traffic to it.
func addGatewayLeg(ctx context.Context, args *skel.CmdArgs, conf *NetConf, vpcNS, vpcName, podNS, podName, podUID string) (err error) {
	state, err := datapath.LoadAgentState()
	if err != nil {
		return err
	}
	if state.Namespace == "" || podNS != state.Namespace {
		return fmt.Errorf("gateway-attach is only honored for pods in the system namespace %q, not %q", state.Namespace, podNS)
	}

	client, err := sdnClient()
	if err != nil {
		return fmt.Errorf("sdn client: %w", err)
	}
	vpc, err := client.SdnV1alpha1().VPCs(vpcNS).Get(ctx, vpcName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get vpc %s/%s: %w", vpcNS, vpcName, err)
	}
	// The VPC's owner must have opened a door: a VPCGateway naming this VPC, with
	// NAT enabled. Not a field on the VPC any more — the boundary is a separate,
	// grantable object (docs/north-south.md). The VPC's boundary is its OLDEST
	// gateway; a second one realizes nothing.
	gws, err := client.SdnV1alpha1().VPCGateways(vpcNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list vpcgateways in %s: %w", vpcNS, err)
	}
	gw := sdnv1alpha1.EffectiveGateway(gws.Items, vpcName)
	if gw == nil || !gw.Spec.NAT.Enabled {
		return fmt.Errorf("vpc %s/%s has no gateway with NAT enabled (create a VPCGateway)", vpcNS, vpcName)
	}
	if vpc.Status.VNI == 0 {
		return fmt.Errorf("vpc %s/%s is not ready (no VNI assigned yet)", vpcNS, vpcName)
	}
	if len(vpc.Spec.CIDRs) == 0 {
		return fmt.Errorf("vpc %s/%s has no CIDR", vpcNS, vpcName)
	}
	_, ipnet, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	if err != nil {
		return fmt.Errorf("parse vpc CIDR: %w", err)
	}
	gwIP := nextIP(cloneIP(ipnet.IP)) // the reserved .1

	// Claim the gateway Port. AlreadyExists means another gateway pod still
	// holds the .1 (e.g. its teardown hasn't run yet); kubelet retries ADD.
	port := &sdnv1alpha1.Port{
		ObjectMeta: metav1.ObjectMeta{
			Name:       portName(vpc.Status.VNI, gwIP.String()),
			Finalizers: []string{sdnv1alpha1.FinalizerSever},
			Labels: map[string]string{
				labelVPCNamespace: vpcNS,
				labelVPC:          vpc.Name,
				labelPodNS:        podNS,
				labelPodName:      podName,
				labelPodUID:       podUID,
			},
		},
		Spec: sdnv1alpha1.PortSpec{
			VPCRef:       sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpc.Name},
			IP:           gwIP.String(),
			Node:         state.NodeName,
			NodeIP:       state.NodeIP,
			PodNamespace: podNS,
			PodName:      podName,
			Gateway:      true,
		},
	}
	created, err := client.SdnV1alpha1().Ports().Create(ctx, port, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("claim gateway port %s: %w", port.Name, err)
	}
	defer func() {
		if err != nil {
			cctx, ccancel := cleanupContext(ctx)
			defer ccancel()
			_ = client.SdnV1alpha1().Ports().Delete(cctx, created.Name, metav1.DeleteOptions{})
		}
	}()

	mtu := cmp.Or(conf.MTU, state.MTU)

	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	var hostVethName string
	var podMAC net.HardwareAddr
	if err = ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		hostVethName = gwHostVethNameFor(args.ContainerID)
		if e := createVeth(gwVethName, hostVethName, mtu, hostNS); e != nil {
			return e
		}
		link, e := netlink.LinkByName(gwVethName)
		if e != nil {
			return e
		}
		gwAddr := &netlink.Addr{IPNet: &net.IPNet{IP: gwIP, Mask: hostMask(gwIP)}}
		gwIsV6 := gwIP.To4() == nil
		if gwIsV6 {
			gwAddr.Flags = unix.IFA_F_NODAD
		}
		if e := netlink.AddrAdd(link, gwAddr); e != nil {
			return fmt.Errorf("add gateway address: %w", e)
		}
		if e := netlink.LinkSetUp(link); e != nil {
			return e
		}
		podMAC = link.Attrs().HardwareAddr
		// Route the whole VPC CIDR out this leg via the link-local hop the host
		// veth answers for (v4: proxy-arp'd 169.254.1.1; v6: fe80::1 assigned
		// outright). onlink: the hop needs no route of its own.
		hop := linkLocalGW
		if gwIsV6 {
			hop = linkLocalGWv6
		}
		if e := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       ipnet,
			Gw:        hop,
			Flags:     int(netlink.FLAG_ONLINK),
		}); e != nil {
			return fmt.Errorf("add VPC route: %w", e)
		}
		// The gateway forwards between its legs — both families; a v6 VPC's
		// gateway still egresses over its dual-stack default-network leg.
		for key, val := range map[string]string{
			"net/ipv4/ip_forward":             "1",
			"net/ipv4/conf/all/rp_filter":     "0",
			"net/ipv4/conf/default/rp_filter": "0",
			"net/ipv6/conf/all/forwarding":    "1",
		} {
			if e := datapath.WriteProcSys(key, val); e != nil {
				return fmt.Errorf("set %s in gateway netns: %w", key, e)
			}
		}
		return nil
	}); err != nil {
		return err
	}

	// Host side is a normal VPC port, flagged as the gateway leg so the
	// datapath blesses the off-VPC sources it forwards inward.
	return configureHostVeth(hostVethName, []net.IP{gwIP}, uint32(vpc.Status.VNI)|datapath.PortGatewayFlag, podMAC)
}

// requireVPCBinding implements default-deny attachment: a VPCBinding in the
// pod's namespace must reference the target VPC (owner namespace + name). The
// pod's namespace is trustworthy (kubelet supplies it via CNI_ARGS), so this is
// a pure data-plane check — no caller identity is involved here; the privileged
// decision was made when the binding was created.
func requireVPCBinding(ctx context.Context, client sdnclientset.Interface, podNS, vpcNS, vpcName string) error {
	list, err := client.SdnV1alpha1().VPCBindings(podNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list vpcbindings in %q: %w", podNS, err)
	}
	for i := range list.Items {
		ref := list.Items[i].Spec.VPCRef
		if ref.Namespace == vpcNS && ref.Name == vpcName {
			return nil
		}
	}
	return fmt.Errorf("no VPCBinding in namespace %q authorizes attaching to VPC %s/%s (default-deny)", podNS, vpcNS, vpcName)
}

// rebindPodIdentity points a claimed Port at the pod binding it now, and at node/nodeIP when set.
func rebindPodIdentity(ctx context.Context, client sdnclientset.Interface, p *sdnv1alpha1.Port, podNS, podName, podUID, iface, podGroups, routeTable, node, nodeIP string) error {
	if p.Labels[sdnv1alpha1.LabelPodNamespace] == podNS &&
		p.Labels[sdnv1alpha1.LabelPodName] == podName &&
		p.Labels[sdnv1alpha1.LabelPodUID] == podUID &&
		p.Labels[sdnv1alpha1.LabelPodInterface] == iface &&
		p.Spec.RouteTable == routeTable &&
		(node == "" || (p.Spec.Node == node && p.Spec.NodeIP == nodeIP)) &&
		(podGroups == "" || p.Annotations[sdnv1alpha1.AnnotationSecurityGroups] == podGroups) {
		return nil
	}
	spec := map[string]any{
		"podNamespace": podNS,
		"podName":      podName,
		"routeTable":   routeTable,
	}
	if node != "" {
		spec["node"] = node
		spec["nodeIP"] = nodeIP
	}
	labels := map[string]any{
		sdnv1alpha1.LabelPodNamespace: podNS,
		sdnv1alpha1.LabelPodName:      podName,
		sdnv1alpha1.LabelPodUID:       podUID,
		sdnv1alpha1.LabelPodInterface: nil,
	}
	if iface != "" {
		labels[sdnv1alpha1.LabelPodInterface] = iface
	}
	patch := map[string]any{
		"metadata": map[string]any{"labels": labels},
		"spec":     spec,
	}
	if podGroups != "" {
		patch["metadata"].(map[string]any)["annotations"] = map[string]string{
			sdnv1alpha1.AnnotationSecurityGroups: podGroups,
		}
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	updated, err := client.SdnV1alpha1().Ports().Patch(ctx, p.Name,
		k8stypes.MergePatchType, raw, metav1.PatchOptions{})
	if err != nil {
		return err
	}
	*p = *updated
	return nil
}

// attachPort returns a pod's VPC IP, pinned MAC (nil without a PortClaim), Port, and whether the Port pre-existed.
func attachPort(ctx context.Context, client sdnclientset.Interface, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim, podGroups, routeTable string) (net.IP, net.HardwareAddr, *sdnv1alpha1.Port, bool, error) {
	return attachPortOn(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, "", claim, podGroups, routeTable)
}

// attachPortOn is attachPort for the pod interface iface; empty means the primary interface.
func attachPortOn(ctx context.Context, client sdnclientset.Interface, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID, iface string, claim *sdnv1alpha1.PortClaim, podGroups, routeTable string) (net.IP, net.HardwareAddr, *sdnv1alpha1.Port, bool, error) {
	_, ipnet, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("parse vpc CIDR: %w", err)
	}

	if claim != nil {
		p, err := claimedPort(ctx, client, claim)
		if err != nil {
			return nil, nil, nil, false, err
		}
		if p != nil {
			ip, mac, err := bindClaimedPort(ctx, client, p, vpc, vpcNS, state, podNS, podName, podUID, iface, podGroups, routeTable)
			return ip, mac, p, err == nil, err
		}
	}

	list, err := client.SdnV1alpha1().Ports().List(ctx, metav1.ListOptions{
		LabelSelector: labelVPCNamespace + "=" + vpcNS + "," + labelVPC + "=" + vpc.Name,
	})
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("list ports: %w", err)
	}
	used := map[string]bool{}
	usedMAC := map[string]bool{}
	for i := range list.Items {
		used[list.Items[i].Spec.IP] = true
		usedMAC[list.Items[i].Spec.MAC] = true
	}
	// ServiceVIPs draw from the same per-VPC keyspace (they walk from the TOP
	// of the CIDR down; Ports walk up) — both allocators check the live union
	// of both kinds, so neither can hand out the other's address.
	vips, err := client.SdnV1alpha1().ServiceVIPs().List(ctx, metav1.ListOptions{
		LabelSelector: labelVPCNamespace + "=" + vpcNS + "," + labelVPC + "=" + vpc.Name,
	})
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("list servicevips: %w", err)
	}
	for i := range vips.Items {
		used[vips.Items[i].Spec.IP] = true
	}

	// Start at network+2 (reserve .0 network and .1 for a future gateway).
	first := nextIP(nextIP(cloneIP(ipnet.IP)))
	candidate := first

	// A claimed Port pins a MAC, and its pinned or requested address is the only candidate.
	var mac net.HardwareAddr
	var want net.IP
	if claim != nil {
		if mac, err = claimMAC(claim, usedMAC); err != nil {
			return nil, nil, nil, false, err
		}
		if want, err = claimIP(claim, ipnet, first); err != nil {
			return nil, nil, nil, false, err
		}
		if want != nil {
			candidate = want
		}
	}

	for ipnet.Contains(candidate) {
		ipStr := candidate.String()
		if used[ipStr] {
			if want != nil {
				return nil, nil, nil, false, fmt.Errorf("PortClaim %s/%s: address %s is held by another Port", claim.Namespace, claim.Name, ipStr)
			}
			candidate = nextIP(candidate)
			continue
		}
		labels := map[string]string{
			labelVPCNamespace: vpcNS,
			labelVPC:          vpc.Name,
			labelPodNS:        podNS,
			labelPodName:      podName,
			labelPodUID:       podUID,
		}
		if iface != "" {
			labels[sdnv1alpha1.LabelPodInterface] = iface
		}
		spec := sdnv1alpha1.PortSpec{
			VPCRef: sdnv1alpha1.VPCRef{Namespace: vpcNS, Name: vpc.Name},
			IP:     ipStr,
			// No fabricIP: the underlay address is the pod's FabricIP claim,
			// not a copy on the tenant object (docs/api-groups.md).
			Node:         state.NodeName,
			NodeIP:       state.NodeIP,
			PodNamespace: podNS,
			PodName:      podName,
			RouteTable:   routeTable,
		}
		if claim != nil {
			labels[sdnv1alpha1.LabelClaimNamespace] = claim.Namespace
			labels[sdnv1alpha1.LabelClaimName] = claim.Name
			labels[sdnv1alpha1.LabelClaimUID] = string(claim.UID)
			spec.MAC = mac.String()
		}
		var annotations map[string]string
		if podGroups != "" {
			annotations = map[string]string{sdnv1alpha1.AnnotationSecurityGroups: podGroups}
		}
		port := &sdnv1alpha1.Port{
			ObjectMeta: metav1.ObjectMeta{
				Name: portName(vpc.Status.VNI, ipStr),
				// The sever finalizer makes revocation replayable: deletion
				// completes only after the port's node agent acknowledges.
				Finalizers:  []string{sdnv1alpha1.FinalizerSever},
				Labels:      labels,
				Annotations: annotations,
			},
			Spec: spec,
		}
		created, err := client.SdnV1alpha1().Ports().Create(ctx, port, metav1.CreateOptions{})
		// AlreadyExists: another Port claimed the name first. Conflict (409):
		// the aggregated registry's cross-kind check — a ServiceVIP holds the
		// same address. Either way the address is taken; walk on.
		if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
			if want != nil {
				return nil, nil, nil, false, fmt.Errorf("PortClaim %s/%s: address %s is held by another Port", claim.Namespace, claim.Name, ipStr)
			}
			used[ipStr] = true
			candidate = nextIP(candidate)
			continue
		}
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("create port: %w", err)
		}
		return candidate, mac, created, false, nil
	}
	return nil, nil, nil, false, fmt.Errorf("no free address in VPC %q (%s)", vpc.Name, vpc.Spec.CIDRs[0])
}

// getPortClaim returns the live PortClaim name in the pod's namespace.
func getPortClaim(ctx context.Context, client sdnclientset.Interface, podNS, name string) (*sdnv1alpha1.PortClaim, error) {
	claim, err := client.SdnV1alpha1().PortClaims(podNS).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get PortClaim %s/%s: %w", podNS, name, err)
	}
	if !claim.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("PortClaim %s/%s is being deleted", podNS, name)
	}
	return claim, nil
}

// claimedPort returns the Port bound to claim, or nil if it has none yet.
func claimedPort(ctx context.Context, client sdnclientset.Interface, claim *sdnv1alpha1.PortClaim) (*sdnv1alpha1.Port, error) {
	list, err := client.SdnV1alpha1().Ports().List(ctx, metav1.ListOptions{
		LabelSelector: sdnv1alpha1.LabelClaimUID + "=" + string(claim.UID),
	})
	if err != nil {
		return nil, fmt.Errorf("list Ports of PortClaim %s/%s: %w", claim.Namespace, claim.Name, err)
	}
	if len(list.Items) == 0 {
		return nil, nil
	}
	return &list.Items[0], nil
}

// bindClaimedPort binds the pod to its claim's Port, taking it over when no other live pod holds it.
func bindClaimedPort(ctx context.Context, client sdnclientset.Interface, p *sdnv1alpha1.Port, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID, iface, podGroups, routeTable string) (net.IP, net.HardwareAddr, error) {
	if p.Spec.VPCRef.Namespace != vpcNS || p.Spec.VPCRef.Name != vpc.Name {
		return nil, nil, fmt.Errorf("Port %s of the pod's PortClaim is in VPC %s/%s, not %s/%s",
			p.Name, p.Spec.VPCRef.Namespace, p.Spec.VPCRef.Name, vpcNS, vpc.Name)
	}
	ip := net.ParseIP(p.Spec.IP)
	if ip == nil {
		return nil, nil, fmt.Errorf("claimed port %s has invalid IP %q", p.Name, p.Spec.IP)
	}
	mac, err := net.ParseMAC(p.Spec.MAC)
	if err != nil {
		return nil, nil, fmt.Errorf("claimed port %s has invalid MAC %q: %w", p.Name, p.Spec.MAC, err)
	}
	// A live holder makes this pod a migration target, staged until cutover.
	node, nodeIP := "", ""
	if p.Spec.Node == "" || !holderLive(ctx, p, podUID) {
		node, nodeIP = state.NodeName, state.NodeIP
	}
	if err := rebindPodIdentity(ctx, client, p, podNS, podName, podUID, iface, podGroups, routeTable, node, nodeIP); err != nil {
		if node != "" {
			return nil, nil, fmt.Errorf("take over claimed port %s: %w", p.Name, err)
		}
		// Best-effort for a staged target: the controller re-points identity at cutover.
		fmt.Fprintf(os.Stderr, "cozyplane: rebind pod identity on %s: %v\n", p.Name, err)
	}
	return ip, mac, nil
}

// holderLive reports whether the Port's recorded pod, if not selfUID, still runs; unreadable counts as running.
func holderLive(ctx context.Context, p *sdnv1alpha1.Port, selfUID string) bool {
	ns, name, uid := p.Labels[labelPodNS], p.Labels[labelPodName], p.Labels[labelPodUID]
	if ns == "" || name == "" || uid == selfUID {
		return false
	}
	pod, err := getPod(ctx, ns, name)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		return true
	}
	return string(pod.UID) == uid && pod.DeletionTimestamp == nil &&
		pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed
}

// getPod reads a pod from the API server.
var getPod = func(ctx context.Context, ns, name string) (*corev1.Pod, error) {
	core, err := coreClient()
	if err != nil {
		return nil, err
	}
	return core.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
}

// claimMAC returns the claim's pinned or requested MAC, or a fresh one unused in the VPC.
func claimMAC(claim *sdnv1alpha1.PortClaim, used map[string]bool) (net.HardwareAddr, error) {
	if s := cmp.Or(claim.Status.MAC, claim.Spec.MAC); s != "" {
		// A secondary address shares its interface's MAC.
		if used[s] && claim.Spec.ParentRef == nil {
			return nil, fmt.Errorf("PortClaim %s/%s: MAC %s is used by another Port in the VPC", claim.Namespace, claim.Name, s)
		}
		return net.ParseMAC(s)
	}
	for range 8 {
		if mac := genMAC(); !used[mac.String()] {
			return mac, nil
		}
	}
	return nil, errors.New("no unused MAC found")
}

// claimIP returns the claim's pinned or requested address, nil if it has none.
func claimIP(claim *sdnv1alpha1.PortClaim, ipnet *net.IPNet, first net.IP) (net.IP, error) {
	s := cmp.Or(claim.Status.IP, claim.Spec.IP)
	if s == "" {
		return nil, nil
	}
	ip := net.ParseIP(s)
	if ip == nil || !ipnet.Contains(ip) || (isV6(ip) != isV6(ipnet.IP)) {
		return nil, fmt.Errorf("PortClaim %s/%s: address %s is outside the VPC CIDR %s", claim.Namespace, claim.Name, s, ipnet)
	}
	if bytesLess(ip, first) {
		return nil, fmt.Errorf("PortClaim %s/%s: address %s is reserved in %s", claim.Namespace, claim.Name, s, ipnet)
	}
	return ip, nil
}

// bytesLess reports whether a sorts before b in the same address family.
func bytesLess(a, b net.IP) bool {
	if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
		a, b = a4, b4
	} else {
		a, b = a.To16(), b.To16()
	}
	return bytes.Compare(a, b) < 0
}

// genMAC returns a random locally-administered unicast MAC.
func genMAC() net.HardwareAddr {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	b[0] = (b[0] | 0x02) &^ 0x01 // locally administered, unicast
	return net.HardwareAddr(b)
}

// portName builds the cluster-scoped Port name v<vni>.<ip-escaped> — the
// address claim, registry-validated to match spec.ip. Shared helper so the
// writer (here), the controller's ServiceVIP twin, and the registry check
// can never drift.
func portName(vni int32, ip string) string {
	return sdn.PortName(vni, ip)
}

// setupVeth creates the pod veth, configures the pod-side address and routes,
// configures the host side, and attaches the classifier with the given net id.
// It also returns the pod interface MAC (the pinned one for a claimed Port) — the bridge
// records it as the fabric IP's permanent neighbour.
func setupVeth(args *skel.CmdArgs, cniVersion string, podIPs []net.IP, pinnedMAC net.HardwareAddr, mtu int, netID uint32) (*current.Result, net.HardwareAddr, error) {
	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return nil, nil, fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	var hostVethName string
	var podMAC net.HardwareAddr
	if err := ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		hostVethName = hostVethNameFor(args.ContainerID)
		if e := createVeth(contVethName, hostVethName, mtu, hostNS); e != nil {
			return e
		}
		mac, e := configurePodIface(podIPs, pinnedMAC)
		podMAC = mac
		return e
	}); err != nil {
		return nil, nil, err
	}

	if err := configureHostVeth(hostVethName, podIPs, netID, podMAC); err != nil {
		return nil, nil, err
	}

	return &current.Result{
		CNIVersion: cniVersion,
		Interfaces: []*current.Interface{{Name: contVethName, Sandbox: args.Netns}},
	}, podMAC, nil
}

// createVeth, called inside the pod netns, creates a veth whose host end in hostNS has datapath.GatewayMAC.
func createVeth(contName, hostName string, mtu int, hostNS ns.NetNS) error {
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.MTU = contName, mtu
	veth := &netlink.Veth{
		LinkAttrs:        attrs,
		PeerName:         hostName,
		PeerNamespace:    netlink.NsFd(int(hostNS.Fd())),
		PeerHardwareAddr: datapath.GatewayMAC,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("create veth %s: %w", hostName, err)
	}
	return hostNS.Do(func(ns.NetNS) error {
		hv, err := netlink.LinkByName(hostName)
		if err != nil {
			return fmt.Errorf("look up %s: %w", hostName, err)
		}
		if err := netlink.LinkSetUp(hv); err != nil {
			return fmt.Errorf("set %s up: %w", hostName, err)
		}
		_ = datapath.WriteProcSys(fmt.Sprintf("net/ipv6/conf/%s/accept_ra", hostName), "0")
		return nil
	})
}

// configurePodIface configures eth0 inside the pod netns, applying pinnedMAC when
// set, and returns the eth0 MAC.
func configurePodIface(podIPs []net.IP, pinnedMAC net.HardwareAddr) (net.HardwareAddr, error) {
	link, err := netlink.LinkByName(contVethName)
	if err != nil {
		return nil, err
	}
	if len(pinnedMAC) == 6 {
		if err := netlink.LinkSetHardwareAddr(link, pinnedMAC); err != nil {
			return nil, fmt.Errorf("pin pod MAC %s: %w", pinnedMAC, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, err
	}
	// One address per family (dual-stack default pods get a v4 and a v6), each
	// with its own on-link gateway + default route.
	for _, podIP := range podIPs {
		if err := addPodAddrRoute(link, podIP); err != nil {
			return nil, err
		}
	}
	// link.Attrs() still holds the pre-pin MAC after LinkSetHardwareAddr.
	if len(pinnedMAC) == 6 {
		return pinnedMAC, nil
	}
	return link.Attrs().HardwareAddr, nil
}

// addPodAddrRoute adds one pod address and its on-link gateway + default route,
// inside the pod netns. The gateway (169.254.1.1 or fe80::1) is never assigned
// anywhere; the host veth answers for it (proxy_arp for v4, its own fe80::1 for
// v6), Calico-style.
func addPodAddrRoute(link netlink.Link, podIP net.IP) error {
	gw := podGateway(podIP)
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: podIP, Mask: hostMask(podIP)}}
	if isV6(podIP) {
		// Ensure v6 is on inside the pod netns, and skip DAD on the /128: it is a
		// point-to-point veth with no possible duplicate, and DAD would leave the
		// address "tentative" (unusable) for ~1s, racing the pod's first packet.
		_ = datapath.WriteProcSys(fmt.Sprintf("net/ipv6/conf/%s/disable_ipv6", contVethName), "0")
		addr.Flags = unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(link, addr); err != nil && !isExist(err) {
		return fmt.Errorf("add pod address: %w", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Scope:     netlink.SCOPE_LINK,
		Dst:       &net.IPNet{IP: gw, Mask: hostMask(gw)},
	}); err != nil && !isExist(err) {
		return fmt.Errorf("add gateway route: %w", err)
	}
	// A v6 default route through a link-local next hop must name the link.
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: gw}); err != nil && !isExist(err) {
		return fmt.Errorf("add default route: %w", err)
	}
	return nil
}

// addFabricLocalRoute lets a VPC pod connect to itself by its own name: kubelet
// maps the pod's hostname to status.podIP in /etc/hosts, and that is the fabric
// IP, which the pod's interface does not carry. The route makes the address
// local to the pod without configuring it anywhere, so nothing that lists
// interface addresses sees or advertises it (docs/internals.md, "The
// dual-address bridge").
//
// A fabric IP inside cidrs, the ranges of the pod's VPCs, gets no route: there
// the address belongs to the VPC, and may be another pod's.
func addFabricLocalRoute(netns string, fabricIP net.IP, cidrs []string) error {
	if sdnv1alpha1.CIDRsOverlap([]string{hostIPNet(fabricIP).String()}, cidrs) {
		return nil
	}
	return ns.WithNetNSPath(netns, func(ns.NetNS) error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return fmt.Errorf("look up lo: %w", err)
		}
		// The runtime may bring lo up only after this plugin has run.
		if err := netlink.LinkSetUp(lo); err != nil {
			return fmt.Errorf("set lo up: %w", err)
		}
		route := &netlink.Route{
			LinkIndex: lo.Attrs().Index,
			Table:     unix.RT_TABLE_LOCAL,
			Type:      unix.RTN_LOCAL,
			Scope:     netlink.SCOPE_HOST,
			Dst:       hostIPNet(fabricIP),
		}
		if isV6(fabricIP) {
			_ = datapath.WriteProcSys("net/ipv6/conf/lo/disable_ipv6", "0")
		}
		if err := netlink.RouteAdd(route); err != nil && !isExist(err) {
			return fmt.Errorf("add local route for the fabric IP %s: %w", fabricIP, err)
		}
		return nil
	})
}

// configureHostVeth brings up the host-side veth, enables proxy_arp and
// forwarding, installs the /32 route (host->local-pod), attaches both classifier
// hooks (from_pod ingress, to_pod egress), and records the pod's network id and
// local endpoint.
func configureHostVeth(name string, podIPs []net.IP, netID uint32, podMAC net.HardwareAddr) error {
	hv, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(hv); err != nil {
		return err
	}
	hasV6 := false
	for _, ip := range podIPs {
		if isV6(ip) {
			hasV6 = true
		}
	}
	sysctls := map[string]string{
		fmt.Sprintf("net/ipv4/conf/%s/proxy_arp", name):  "1",
		fmt.Sprintf("net/ipv4/conf/%s/forwarding", name): "1",
	}
	if hasV6 {
		// Enable v6 on the host veth so it can own the gateway address below.
		sysctls[fmt.Sprintf("net/ipv6/conf/%s/disable_ipv6", name)] = "0"
	}
	for key, val := range sysctls {
		if err := datapath.WriteProcSys(key, val); err != nil {
			return err
		}
	}
	// Give the host veth the pod's on-link gateway (fe80::1) so it answers the
	// pod's NDP natively. Linux NDP *proxy* (proxy_ndp) does not cover link-local
	// targets, so — unlike v4's proxy_arp for 169.254.1.1 — we assign the address
	// outright. It is a distinct link per veth pair, so fe80::1 never collides.
	if hasV6 {
		// The mask must be 16 bytes for a 16-byte address: an 8-byte
		// CIDRMask(64, 64) here made netlink fall back to prefixlen 0, and the
		// kernel then installed `default dev <veth>` (the on-link route of a
		// /0 address) — at metric 256 that outranks a host's RA default and
		// hijacks node v6 egress. The agent's rebuild heals old veths.
		if err := netlink.AddrAdd(hv, &netlink.Addr{
			IPNet: &net.IPNet{IP: linkLocalGWv6, Mask: net.CIDRMask(64, 128)},
			Flags: unix.IFA_F_NODAD,
		}); err != nil && !isExist(err) {
			return fmt.Errorf("add v6 gateway address on host veth: %w", err)
		}
	}

	idx := hv.Attrs().Index

	// A default-network pod has a unique IP, reached by the host through a
	// main-table host route (one per family). VPC pods are delivered by eBPF
	// (same-node redirect, cross-node from_overlay) or, north-south, by the
	// bridge's per-pod table — never by a main-table VPC-IP route, which would
	// collide under overlapping CIDRs. So install the route only for net 0.
	if netID == 0 {
		for _, podIP := range podIPs {
			if err := datapath.SetHostRoute(idx, podIP); err != nil {
				return err
			}
		}
	}

	fromPod, err := datapath.OpenPinnedProgram()
	if err != nil {
		return err
	}
	defer fromPod.Close()
	if err := datapath.AttachIngress(idx, fromPod); err != nil {
		return err
	}

	toPod, err := datapath.OpenPinnedToPod()
	if err != nil {
		return err
	}
	defer toPod.Close()
	if err := datapath.AttachEgress(idx, toPod); err != nil {
		return err
	}

	// Mirror the ports/locals payload onto the veth's link alias — the rebuild
	// record a restarted agent re-derives the maps from after a map-ABI
	// recreate, and the witness that keeps the entries below from being pruned
	// as stale (see datapath/rebuild.go). Written BEFORE the map entries so no
	// entry ever exists without its alias.
	if err := datapath.SetVethAlias(hv, netID, podIPs, podMAC); err != nil {
		return err
	}
	if err := datapath.SetPortNet(idx, netID); err != nil {
		return err
	}
	// Record a local endpoint per address (keyed by network id, so overlapping
	// VPCs stay distinct) for eBPF-redirect delivery through to_pod.
	for _, podIP := range podIPs {
		if err := datapath.SetLocal(datapath.PortNet(netID), podIP, idx, podMAC); err != nil {
			return err
		}
	}
	return nil
}

func cmdDel(args *skel.CmdArgs) error {
	ctx, cancel := operationContext()
	defer cancel()

	// Clear the ports map entries; the host veths (and their tc filters) go
	// with the pod veths deleted below. Capture the VPC veth's net id first so the
	// local delivery entry can be cleaned by (net, VPC IP) below even when this
	// pod's Port cannot be consulted — a migration source whose claimed Port
	// has been re-pointed to the target pod, so a Port lookup by this pod misses.
	vpcNet, haveVPCNet, hostIdx := uint32(0), false, 0
	for _, name := range []string{hostVethNameFor(args.ContainerID), gwHostVethNameFor(args.ContainerID)} {
		if hv, e := netlink.LinkByName(name); e == nil {
			if name == hostVethNameFor(args.ContainerID) {
				datapath.ReleaseVethLocals(hv)
				hostIdx = hv.Attrs().Index
				if n, ok, e := datapath.GetPortNet(hv.Attrs().Index); e == nil && ok {
					vpcNet, haveVPCNet = n, true
				}
			}
			_ = datapath.DelPortNet(hv.Attrs().Index)
			_ = datapath.DetachVeth(hv.Attrs().Index)
		}
	}

	// Secondary interfaces are found by their host veths, not by the pod's annotations: the pod may be gone.
	if err := datapath.ReleaseSecondaryVeths(args.ContainerID); err != nil {
		fmt.Fprintf(os.Stderr, "cozyplane: release secondary interfaces: %v\n", err)
	}

	podNS, podName, podUID, _ := podIdentity(args)

	// Release a VPC Port if this pod had one. Prefer the pod UID (unique, never
	// reused) so a stale DEL can't delete a newer pod's Port that reuses a name.
	selector := fmt.Sprintf("%s=%s,%s=%s", labelPodNS, podNS, labelPodName, podName)
	if podUID != "" {
		selector = labelPodUID + "=" + podUID
	}
	if client, e := sdnClient(); e == nil && (podUID != "" || (podNS != "" && podName != "")) {
		if list, e := client.SdnV1alpha1().Ports().List(ctx, metav1.ListOptions{
			LabelSelector: selector,
		}); e == nil {
			for i := range list.Items {
				p := &list.Items[i]
				// The VPC/gateway-leg local entry is keyed by (net id, VPC IP);
				// net id is the VNI encoded in the Port name.
				if net_, ok := netFromPortName(p.Name); ok {
					_ = datapath.DelLocal(net_, net.ParseIP(p.Spec.IP))
				}
				// A claimed Port lives as long as its PortClaim, not its pod.
				if p.Labels[sdnv1alpha1.LabelClaimUID] != "" {
					continue
				}
				_ = client.SdnV1alpha1().Ports().Delete(ctx, p.Name, metav1.DeleteOptions{})
			}
		}
	}

	// The bridge is keyed by the pod's underlay address, which lives in its
	// FabricIP claim(s) — read them BEFORE releasing, since releasing is what
	// destroys them.
	if podUID != "" {
		if lc, e := localClient(); e == nil {
			if list, e2 := lc.LocalV1alpha1().FabricIPs().List(ctx, metav1.ListOptions{
				LabelSelector: labelFabricPodUID + "=" + podUID,
			}); e2 == nil {
				for i := range list.Items {
					_ = datapath.DelBridge(list.Items[i].Spec.Address, hostVethNameFor(args.ContainerID))
				}
			}
		}
	}

	// Release the underlay claim(s). Best-effort by design: if this DEL never
	// runs (the node died, kubelet was down when the pod went away), the
	// controller's GC reaps the FabricIP once the pod is gone. That is the whole
	// reason the address is an object and not a line in host-local's file store,
	// where a missed DEL leaked the address permanently (docs/api-groups.md).
	// Keyed on pod UID, so a reused pod name cannot reap the new pod's address.
	if podUID != "" {
		if lc, e := localClient(); e == nil {
			releaseFabricIPs(ctx, lc, podUID)
		}
	}

	if args.Netns == "" {
		return nil
	}
	return ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		// The gateway leg's VPC-IP local entry was cleared above via its Port.
		_, _ = ip.DelLinkByNameAddr(gwVethName)
		addrs, e := ip.DelLinkByNameAddr(contVethName)
		if e == ip.ErrLinkNotFound {
			return nil
		}
		// Release the default-network local entry (net 0), and — for a VPC pod —
		// the VPC-net entry too, keyed by (captured net, VPC IP from the veth).
		// Doing it from the veth address makes cleanup independent of the Port,
		// so a migration source clears its own local delivery entry even though
		// its claimed Port now points at the target pod.
		for _, a := range addrs {
			if a.IP != nil {
				// A default-network PortClaim's address may already be delivered to a newer pod on this node.
				if hostIdx != 0 {
					_ = datapath.DelLocalOn(0, a.IP, hostIdx)
				} else {
					_ = datapath.DelLocal(0, a.IP)
				}
				if haveVPCNet && vpcNet != 0 {
					_ = datapath.DelLocal(vpcNet, a.IP)
				}
			}
		}
		return e
	})
}

// netFromPortName parses the VNI (network id) out of a Port name
// (v<vni>.<ip-dashed>). The name encodes the VNI by construction.
func netFromPortName(name string) (uint32, bool) {
	if len(name) < 2 || name[0] != 'v' {
		return 0, false
	}
	dot := strings.IndexByte(name, '.')
	if dot <= 1 {
		return 0, false
	}
	vni, err := strconv.ParseUint(name[1:dot], 10, 32)
	if err != nil || vni == 0 {
		return 0, false
	}
	return uint32(vni), true
}

func cmdCheck(args *skel.CmdArgs) error { return nil }

func hostVethNameFor(containerID string) string {
	id := containerID
	if len(id) > 11 {
		id = id[:11]
	}
	return "cph" + id
}

// gwHostVethNameFor names the host side of a gateway pod's VPC leg.
func gwHostVethNameFor(containerID string) string {
	id := containerID
	if len(id) > 11 {
		id = id[:11]
	}
	return "cpg" + id
}

func cloneIP(in net.IP) net.IP {
	out := make(net.IP, len(in))
	copy(out, in)
	return out
}

// isExist reports whether err is an "already exists" error (e.g. re-adding a
// proxy neighbour that survived a previous CNI ADD).
func isExist(err error) bool {
	return err != nil && errors.Is(err, syscall.EEXIST)
}

// nextIP returns the IP after ip, incrementing in place on a copy. It works in
// the address's own width — 4 bytes for v4, 16 for v6 — so IPAM walks a v6 CIDR
// the same way it walks a v4 one.
func nextIP(ip net.IP) net.IP {
	// Pick the native width first: To4() is non-nil only for v4. Cloning must
	// happen after the family choice — cloneIP(nil) yields a length-0 slice, not
	// nil, so a `cloneIP(To4())==nil` guard would wrongly keep the empty v4 form.
	base := ip.To4()
	if base == nil {
		base = ip.To16()
	}
	out := cloneIP(base)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

// stampVPCIdentity writes the pod's own VPC address and MAC onto the pod
// (docs/multitenancy.md R1) — the one place a tenant can read them.
//
// It is deliberately a pod annotation and not a namespaced object mirroring the
// Port: a second object holding a copy of the address is the stale-copy bug we
// removed when Port.spec.fabricIP was normalized away. An annotation on the pod
// cannot outlive, or drift from, the claim it describes.
func stampVPCIdentity(ctx context.Context, podNS, podName string, vpcIP net.IP, mac net.HardwareAddr) {
	if podNS == "" || podName == "" || vpcIP == nil {
		return
	}
	core, err := coreClient()
	if err != nil {
		return // best-effort: the pod works, it just cannot name its own address
	}
	patch := fmt.Appendf(nil, `{"metadata":{"annotations":{%q:%q,%q:%q}}}`,
		sdnv1alpha1.AnnotationVPCIP, vpcIP.String(),
		sdnv1alpha1.AnnotationVPCMAC, mac.String())
	_, _ = core.CoreV1().Pods(podNS).Patch(ctx, podName,
		k8stypes.MergePatchType, patch, metav1.PatchOptions{})
}
