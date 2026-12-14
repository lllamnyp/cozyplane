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
	// VPC names the VPC a secondary attachment joins, in the AnnotationVPC syntax. It is read from the
	// NetworkAttachmentDefinition the pod selects: by cozyplane itself in native mode, or by a meta-plugin
	// such as Multus that delegates an interface other than eth0 to cozyplane.
	VPC string `json:"vpc,omitempty"`
	// MultiNetwork says who serves the pod's k8s.v1.cni.cncf.io/networks selection. "native" (the default)
	// has the primary ADD attach every selected network and write k8s.v1.cni.cncf.io/network-status itself;
	// "delegate" leaves both to a meta-plugin in front of cozyplane, which would otherwise attach them twice.
	MultiNetwork string `json:"multiNetwork,omitempty"`
}

// multiNetworkDelegate is the MultiNetwork mode that leaves the pod's network selection to a meta-plugin.
const multiNetworkDelegate = "delegate"

// nativeMultiNetwork reports whether cozyplane serves the pod's secondary networks itself.
func (c *NetConf) nativeMultiNetwork() bool {
	return c.MultiNetwork != multiNetworkDelegate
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
	if isSecondary(args) {
		return addSecondary(ctx, args, conf, podNS, podName, podUID)
	}

	// Resolve VPC membership from the pod annotations (best-effort: if the API
	// is unreachable, fall back to the default network).
	vpcAnno, gwAnno, claimName, podLabels, routeTable, networks := "", "", "", "", "", ""
	if core, e := coreClient(); e == nil && podNS != "" && podName != "" {
		if pod, e := core.CoreV1().Pods(podNS).Get(ctx, podName, metav1.GetOptions{}); e == nil {
			vpcAnno = pod.Annotations[vpcAnnotation]
			networks = pod.Annotations[networksAnnotation]
			gwAnno = pod.Annotations[gatewayAnnotation]
			// The pod chooses its route table (docs/vpc-egress.md §2.4).
			routeTable = pod.Annotations[sdnv1alpha1.AnnotationRouteTable]
			claimName = pod.Annotations[sdnv1alpha1.AnnotationPortClaim]
			// Snapshot the pod's labels for SecurityGroup membership: the
			// controller resolves Port.status.groups from this claim-time copy.
			podLabels = podLabelsJSON(pod.Labels)
		}
	}

	if claimName != "" || vpcAnno != "" {
		if gwAnno != "" {
			return fmt.Errorf("%s and %s are mutually exclusive: a gateway pod lives on the default network", vpcAnnotation, gatewayAnnotation)
		}
		var claim *sdnv1alpha1.PortClaim
		var vpcNS, vpcName string
		if vpcAnno != "" {
			vpcNS, vpcName = parseVPCRef(vpcAnno, podNS)
		}
		if claimName != "" {
			client, err := sdnClient()
			if err != nil {
				return fmt.Errorf("sdn client: %w", err)
			}
			if claim, err = getPortClaim(ctx, client, podNS, claimName); err != nil {
				return err
			}
			ref := claim.Spec.VPCRef
			if vpcAnno == "" {
				vpcNS, vpcName = ref.Namespace, ref.Name
			} else if ref.Namespace != vpcNS || ref.Name != vpcName {
				return fmt.Errorf("PortClaim %s/%s is for VPC %s/%s, but the pod attaches to %s/%s",
					podNS, claimName, ref.Namespace, ref.Name, vpcNS, vpcName)
			}
		}
		result, err := addVPC(ctx, args, conf, vpcNS, vpcName, podNS, podName, podUID, claim, podLabels, routeTable)
		if err != nil {
			return err
		}
		return finishAdd(ctx, args, conf, result, networks, podNS, podName, podUID)
	}
	result, err := addDefault(ctx, args, conf)
	if err != nil {
		return err
	}
	if gwAnno != "" {
		// A gateway pod is a default-network pod with a second leg into the VPC.
		vpcNS, vpcName := parseVPCRef(gwAnno, podNS)
		if err := addGatewayLeg(ctx, args, conf, vpcNS, vpcName, podNS, podName, podUID); err != nil {
			return err
		}
	}
	return finishAdd(ctx, args, conf, result, networks, podNS, podName, podUID)
}

// finishAdd attaches the secondary networks the pod asks for, when cozyplane serves them itself, and
// prints the primary interface's result: the runtime only ever learns about eth0.
func finishAdd(ctx context.Context, args *skel.CmdArgs, conf *NetConf, result *current.Result, networks, podNS, podName, podUID string) error {
	if conf.nativeMultiNetwork() && networks != "" {
		if err := addPodNetworks(ctx, args, conf, result, networks, podNS, podName, podUID); err != nil {
			return err
		}
	}
	return types.PrintResult(result, conf.CNIVersion)
}

// podLabelsJSON is the claim-time copy of a pod's labels stamped on its Ports (AnnotationPodLabels); empty without labels.
func podLabelsJSON(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	b, err := json.Marshal(labels)
	if err != nil {
		return ""
	}
	return string(b)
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

// addDefault attaches the pod to the default/system network with host-local
// IPAM and returns the CNI result (the caller prints it — a gateway pod adds
// its VPC leg first).
func addDefault(ctx context.Context, args *skel.CmdArgs, conf *NetConf) (result *current.Result, err error) {
	state, err := datapath.LoadAgentState()
	if err != nil {
		return nil, err
	}
	mtu := conf.MTU
	if mtu == 0 {
		mtu = state.MTU
	}

	podNS, podName, podUID, err := podIdentity(args)
	if err != nil {
		return nil, err
	}
	lc, err := localClient()
	if err != nil {
		return nil, err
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

	result, _, err = setupVeth(args, conf.CNIVersion, podIPs, nil, mtu, 0, nil)
	if err != nil {
		return nil, err
	}
	result.IPs = make([]*current.IPConfig, 0, len(podIPs))
	for _, ip := range podIPs {
		result.IPs = append(result.IPs, &current.IPConfig{
			Address:   *hostIPNet(ip),
			Interface: current.Int(0),
		})
	}
	return result, nil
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
func addVPC(ctx context.Context, args *skel.CmdArgs, conf *NetConf, vpcNS, vpcName, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim, podLabels, routeTable string) (result *current.Result, err error) {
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
	// A VLAN-backed VPC (docs/vlan-vpc.md): bound, and carried by this node.
	var (
		vlan    *vlanPlan
		network *sdnv1alpha1.ProviderNetwork
	)
	if vpc.Spec.ProviderNetworkRef != nil {
		if vlan, err = resolveVLAN(ctx, client, vpc); err != nil {
			return nil, err
		}
		network = vlan.network
	}

	state, err := datapath.LoadAgentState()
	if err != nil {
		return nil, err
	}
	mtu := conf.MTU
	if mtu == 0 {
		mtu = int(vpc.Spec.MTU)
	}
	if mtu == 0 {
		mtu = state.MTU
	}
	if vlan != nil {
		// No Geneve overhead on a VLAN: the conf's (overlay) MTU does not
		// apply, the VPC's or the link's does.
		mtu = cmp.Or(int(vpc.Spec.MTU), vlan.linkMTU, state.MTU)
	}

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
	vpcIP, pinnedMAC, port, bound, err := attachPort(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, claim, podLabels, routeTable, network)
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
	rawNet := uint32(vpc.Status.VNI)
	var iface *vlanIface
	if vlan != nil {
		rawNet |= datapath.PortVLANFlag
		iface = &vlan.iface
	}
	var podMAC net.HardwareAddr
	result, podMAC, err = setupVeth(args, conf.CNIVersion, []net.IP{vpcIP}, pinnedMAC, mtu, rawNet, iface)
	if err != nil {
		return nil, err
	}
	// A VLAN Port is a switch port: the L2 table and the link's unicast filter
	// learn its MAC (docs/vlan-vpc.md §5.1, §5.10). A migration target is
	// staged until cutover, like its locals entry below.
	if vlan != nil {
		staged := bound && port.Spec.Node != "" && port.Spec.Node != state.NodeName
		hv, lerr := netlink.LinkByName(hostVethNameFor(args.ContainerID))
		if lerr != nil {
			return nil, fmt.Errorf("host veth: %w", lerr)
		}
		if err = datapath.SetVLANPort(uint32(vpc.Status.VNI), podMAC, vpcIP, hv.Attrs().Index, staged); err != nil {
			return nil, err
		}
		if err = datapath.AddUnicastFilter(vlan.linkIfindex, podMAC); err != nil {
			return nil, err
		}
		if err = datapath.AddVLANFloodPort(uint32(vpc.Status.VNI), hv.Attrs().Index); err != nil {
			return nil, err
		}
	}

	// R1 (docs/multitenancy.md): stamp the workload with the identity we just gave
	// it. A tenant cannot read the Port (it is cluster-scoped, and no tenant role
	// may ever include a cluster-scoped read), and status.podIP is the FABRIC IP —
	// so without this the tenant cannot discover its own VPC address at all.
	//
	// Best-effort: it is a convenience projection, not datapath state. If it fails
	// the pod still works; it just cannot tell you its own address.
	stampVPCIdentity(ctx, podNS, podName, vpcNS, vpcName, vpcIP, podMAC)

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

	mtu := conf.MTU
	if mtu == 0 {
		mtu = int(vpc.Spec.MTU)
	}
	if mtu == 0 {
		mtu = state.MTU
	}

	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	var hostVethName string
	var podMAC net.HardwareAddr
	if err = ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		hostVeth, _, e := ip.SetupVethWithName(gwVethName, gwHostVethNameFor(args.ContainerID), mtu, "", hostNS)
		if e != nil {
			return e
		}
		hostVethName = hostVeth.Name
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
func rebindPodIdentity(ctx context.Context, client sdnclientset.Interface, p *sdnv1alpha1.Port, podNS, podName, podUID, podLabels, routeTable, node, nodeIP string) error {
	if p.Labels[sdnv1alpha1.LabelPodNamespace] == podNS &&
		p.Labels[sdnv1alpha1.LabelPodName] == podName &&
		p.Labels[sdnv1alpha1.LabelPodUID] == podUID &&
		p.Spec.RouteTable == routeTable &&
		(node == "" || (p.Spec.Node == node && p.Spec.NodeIP == nodeIP)) &&
		(podLabels == "" || p.Annotations[sdnv1alpha1.AnnotationPodLabels] == podLabels) {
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
	patch := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]string{
				sdnv1alpha1.LabelPodNamespace: podNS,
				sdnv1alpha1.LabelPodName:      podName,
				sdnv1alpha1.LabelPodUID:       podUID,
			},
		},
		"spec": spec,
	}
	if podLabels != "" {
		patch["metadata"].(map[string]any)["annotations"] = map[string]string{
			sdnv1alpha1.AnnotationPodLabels: podLabels,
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
func attachPort(ctx context.Context, client sdnclientset.Interface, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID string, claim *sdnv1alpha1.PortClaim, podLabels, routeTable string, network *sdnv1alpha1.ProviderNetwork) (net.IP, net.HardwareAddr, *sdnv1alpha1.Port, bool, error) {
	return attachPortOn(ctx, client, vpc, vpcNS, state, podNS, podName, podUID, "", claim, podLabels, routeTable, network)
}

// attachPortOn is attachPort for the pod interface iface; empty means the primary interface.
// network is the provider network backing a VLAN VPC, nil for an overlay VPC.
func attachPortOn(ctx context.Context, client sdnclientset.Interface, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID, iface string, claim *sdnv1alpha1.PortClaim, podLabels, routeTable string, network *sdnv1alpha1.ProviderNetwork) (net.IP, net.HardwareAddr, *sdnv1alpha1.Port, bool, error) {
	_, ipnet, err := net.ParseCIDR(vpc.Spec.CIDRs[0])
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("parse vpc CIDR: %w", err)
	}
	// Overlay VPCs allocate from network+2 (.1 is the gateway leg's); a
	// VLAN-backed VPC allocates inside its ProviderNetwork's plan (§4.3).
	policy := overlayPolicy(ipnet)
	if network != nil {
		policy = vlanPolicy(network, ipnet)
	}

	if claim != nil {
		p, err := claimedPort(ctx, client, claim)
		if err != nil {
			return nil, nil, nil, false, err
		}
		if p != nil {
			ip, mac, err := bindClaimedPort(ctx, client, p, vpc, vpcNS, state, podNS, podName, podUID, podLabels, routeTable)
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

	candidate := policy.start()

	// A claimed Port pins a MAC, and its pinned or requested address is the only candidate.
	var mac net.HardwareAddr
	var want net.IP
	if claim != nil {
		if mac, err = claimMAC(claim, usedMAC); err != nil {
			return nil, nil, nil, false, err
		}
		if want, err = claimIP(claim, policy); err != nil {
			return nil, nil, nil, false, err
		}
		if want != nil {
			candidate = want
		}
	}

	for candidate != nil {
		ipStr := candidate.String()
		if used[ipStr] {
			if want != nil {
				return nil, nil, nil, false, fmt.Errorf("PortClaim %s/%s: address %s is held by another Port", claim.Namespace, claim.Name, ipStr)
			}
			candidate = policy.next(candidate)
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
		if podLabels != "" {
			annotations = map[string]string{sdnv1alpha1.AnnotationPodLabels: podLabels}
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
			candidate = policy.next(candidate)
			continue
		}
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("create port: %w", err)
		}
		return candidate, mac, created, false, nil
	}
	return nil, nil, nil, false, policy.exhausted(vpc.Name)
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
func bindClaimedPort(ctx context.Context, client sdnclientset.Interface, p *sdnv1alpha1.Port, vpc *sdnv1alpha1.VPC, vpcNS string, state *datapath.AgentState, podNS, podName, podUID, podLabels, routeTable string) (net.IP, net.HardwareAddr, error) {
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
	if err := rebindPodIdentity(ctx, client, p, podNS, podName, podUID, podLabels, routeTable, node, nodeIP); err != nil {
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
		if used[s] {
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
func claimIP(claim *sdnv1alpha1.PortClaim, policy addrPolicy) (net.IP, error) {
	s := cmp.Or(claim.Status.IP, claim.Spec.IP)
	if s == "" {
		return nil, nil
	}
	ip := net.ParseIP(s)
	if err := policy.checkRequested(ip); err != nil {
		return nil, fmt.Errorf("PortClaim %s/%s: address %s %w", claim.Namespace, claim.Name, s, err)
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
func setupVeth(args *skel.CmdArgs, cniVersion string, podIPs []net.IP, pinnedMAC net.HardwareAddr, mtu int, netID uint32, vlan *vlanIface) (*current.Result, net.HardwareAddr, error) {
	hostNS, err := ns.GetCurrentNS()
	if err != nil {
		return nil, nil, fmt.Errorf("get host netns: %w", err)
	}
	defer hostNS.Close()

	var hostVethName string
	var podMAC net.HardwareAddr
	if err := ns.WithNetNSPath(args.Netns, func(ns.NetNS) error {
		hostVeth, _, e := ip.SetupVethWithName(contVethName, hostVethNameFor(args.ContainerID), mtu, "", hostNS)
		if e != nil {
			return e
		}
		hostVethName = hostVeth.Name
		mac, e := configurePodIface(podIPs, pinnedMAC, vlan)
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
		Interfaces: []*current.Interface{{Name: contVethName, Mac: podMAC.String(), Sandbox: args.Netns}},
	}, podMAC, nil
}

// configurePodIface configures eth0 inside the pod netns, applying pinnedMAC when
// set, and returns the eth0 MAC. vlan is set for a Port of a VLAN-backed VPC.
func configurePodIface(podIPs []net.IP, pinnedMAC net.HardwareAddr, vlan *vlanIface) (net.HardwareAddr, error) {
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
		add := addPodAddrRoute
		if vlan != nil {
			add = func(l netlink.Link, ip net.IP) error { return addVLANAddrRoute(l, ip, vlan) }
		}
		if err := add(link, podIP); err != nil {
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
		fmt.Sprintf("net/ipv4/conf/%s/rp_filter", name):  "0",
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
			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: idx,
				Scope:     netlink.SCOPE_LINK,
				Dst:       &net.IPNet{IP: podIP, Mask: hostMask(podIP)},
			}); err != nil && !isExist(err) {
				return fmt.Errorf("add pod host route: %w", err)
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
	if isSecondary(args) {
		conf, _ := loadConf(args.StdinData) // nil on a bad configuration: the rest of the release goes ahead
		return delSecondary(ctx, args, conf)
	}

	// Clear the ports map entries; the host veths (and their tc filters) go
	// with the pod veths deleted below. Capture the VPC veth's net id first so the
	// local delivery entry can be cleaned by (net, VPC IP) below even when this
	// pod's Port cannot be consulted — a migration source whose claimed Port
	// has been re-pointed to the target pod, so a Port lookup by this pod misses.
	vpcNet, haveVPCNet := uint32(0), false
	for _, name := range []string{hostVethNameFor(args.ContainerID), gwHostVethNameFor(args.ContainerID)} {
		if hv, e := netlink.LinkByName(name); e == nil {
			if name == hostVethNameFor(args.ContainerID) {
				if n, ok, e := datapath.GetPortNet(hv.Attrs().Index); e == nil && ok {
					vpcNet, haveVPCNet = n, true
				}
				// A VLAN Port leaves the L2 table and the link's unicast
				// filter with its veth (the filter only if the entry was
				// still this veth's: a newer ADD may own the MAC now).
				if rec, ok := datapath.VethRecordOf(hv); ok && rec.VLAN {
					_ = datapath.DelVLANFloodPort(rec.Net, hv.Attrs().Index)
					if removed, e := datapath.DelVLANPort(rec.Net, rec.MAC, hv.Attrs().Index); e == nil && removed {
						if link, _, ok, e := datapath.VLANNetOf(rec.Net); e == nil && ok {
							_ = datapath.DelUnicastFilter(link, rec.MAC)
						}
					}
				}
			}
			_ = datapath.DelPortNet(hv.Attrs().Index)
			_ = datapath.DetachVeth(hv.Attrs().Index)
		}
	}

	podNS, podName, podUID, _ := podIdentity(args)

	// Release a VPC Port if this pod had one. Prefer the pod UID (unique, never
	// reused) so a stale DEL can't delete a newer pod's Port that reuses a name.
	selector := fmt.Sprintf("%s=%s,%s=%s", labelPodNS, podNS, labelPodName, podName)
	if podUID != "" {
		selector = labelPodUID + "=" + podUID
	}
	// A secondary attachment's Port is released by its own DEL, which the runtime issues per interface.
	selector += ",!" + sdnv1alpha1.LabelPodInterface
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

	// Kubelet issues one DEL, for eth0, so the secondary interfaces cozyplane attached itself go with it.
	if conf, e := loadConf(args.StdinData); e == nil && conf.nativeMultiNetwork() {
		delPodNetworks(ctx, args, podNS, podName, podUID)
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
				_ = datapath.DelLocal(0, a.IP)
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
// (docs/multitenancy.md R1) — the one place a tenant can read them — and starts
// the pod's per-VPC address map (AnnotationVPCIPs) with the primary interface's
// entry. The primary interface is attached first, so starting the map afresh
// here drops whatever the pod was created with, and each secondary interface
// adds its own entry after it.
//
// It is deliberately a pod annotation and not a namespaced object mirroring the
// Port: a second object holding a copy of the address is the stale-copy bug we
// removed when Port.spec.fabricIP was normalized away. An annotation on the pod
// cannot outlive, or drift from, the claim it describes.
func stampVPCIdentity(ctx context.Context, podNS, podName, vpcNS, vpcName string, vpcIP net.IP, mac net.HardwareAddr) {
	if podNS == "" || podName == "" || vpcIP == nil {
		return
	}
	core, err := coreClient()
	if err != nil {
		return // best-effort: the pod works, it just cannot name its own address
	}
	_ = stampVPCIPs(ctx, core, podNS, podName, vpcRefKey(vpcNS, vpcName, podNS), vpcIP, true, map[string]string{
		sdnv1alpha1.AnnotationVPCIP:  vpcIP.String(),
		sdnv1alpha1.AnnotationVPCMAC: mac.String(),
	})
}

// stampSecondaryVPCIP records a secondary interface's address in the pod's
// per-VPC address map, or forgets it when ip is nil. Best-effort, like the
// primary interface's stamp: the interface works without it.
func stampSecondaryVPCIP(ctx context.Context, podNS, podName, vpcNS, vpcName string, ip net.IP) {
	if podNS == "" || podName == "" || vpcName == "" {
		return
	}
	core, err := coreClient()
	if err != nil {
		return
	}
	_ = stampVPCIPs(ctx, core, podNS, podName, vpcRefKey(vpcNS, vpcName, podNS), ip, false, nil)
}
