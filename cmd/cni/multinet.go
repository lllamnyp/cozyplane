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

package main

// Native multi-network (docs/secondary-attachments.md): the primary ADD reads the
// pod's k8s.v1.cni.cncf.io/networks selection, attaches every selected network as a
// secondary VPC interface and reports them all in k8s.v1.cni.cncf.io/network-status.
// That is the whole contract KubeVirt holds a multi-network CNI to, so a VM gets
// its secondary NICs with no meta-plugin in front of cozyplane.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/containernetworking/cni/pkg/skel"
	current "github.com/containernetworking/cni/pkg/types/100"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

const (
	networksAnnotation      = "k8s.v1.cni.cncf.io/networks"
	networkStatusAnnotation = "k8s.v1.cni.cncf.io/network-status"

	// maxIfNameLen is IFNAMSIZ minus the terminating NUL.
	maxIfNameLen = 15
	// networkStatusAttempts bounds the retries of the network-status patch on a conflict.
	networkStatusAttempts = 5
)

// networkSelection is one element of a pod's network selection, the NetworkSelectionElement of the
// Network Plumbing Working Group's multi-network specification, cut down to what cozyplane serves.
type networkSelection struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	Interface string   `json:"interface,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	IPs       []string `json:"ips,omitempty"`
}

// ref is the selected NetworkAttachmentDefinition as "<namespace>/<name>", the name network-status reports.
func (s networkSelection) ref() string { return s.Namespace + "/" + s.Name }

// parseNetworkSelections reads a k8s.v1.cni.cncf.io/networks value: either a JSON list of selection
// elements, or the short form, a comma-separated list of "<name>", "<namespace>/<name>" and either
// one followed by "@<interface>". An element that names no namespace selects from the pod's, and one
// that names no interface gets net<N>, N being its position counted from one, as Multus names them.
func parseNetworkSelections(value, podNS string) ([]networkSelection, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var sel []networkSelection
	if strings.HasPrefix(value, "[") {
		if err := json.Unmarshal([]byte(value), &sel); err != nil {
			return nil, fmt.Errorf("parse %s: %w", networksAnnotation, err)
		}
	} else {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			var s networkSelection
			if i := strings.LastIndex(item, "@"); i >= 0 {
				item, s.Interface = item[:i], item[i+1:]
			}
			if i := strings.Index(item, "/"); i >= 0 {
				s.Namespace, s.Name = item[:i], item[i+1:]
			} else {
				s.Name = item
			}
			sel = append(sel, s)
		}
	}

	seen := map[string]bool{contVethName: true}
	for i := range sel {
		s := &sel[i]
		s.Name, s.Namespace, s.Interface = strings.TrimSpace(s.Name), strings.TrimSpace(s.Namespace), strings.TrimSpace(s.Interface)
		if s.Name == "" || strings.Contains(s.Name, "/") {
			return nil, fmt.Errorf("%s: element %d names no network", networksAnnotation, i+1)
		}
		if s.Namespace == "" {
			s.Namespace = podNS
		}
		if s.Interface == "" {
			s.Interface = fmt.Sprintf("net%d", i+1)
		}
		if len(s.Interface) > maxIfNameLen || strings.ContainsAny(s.Interface, "/ \t") {
			return nil, fmt.Errorf("%s: %q is not a usable interface name", networksAnnotation, s.Interface)
		}
		if seen[s.Interface] {
			return nil, fmt.Errorf("%s: interface %s is requested twice", networksAnnotation, s.Interface)
		}
		seen[s.Interface] = true
		if len(s.IPs) > 0 {
			return nil, fmt.Errorf("%s: network %s asks for addresses %v; cozyplane assigns a VPC address, pin one through a PortClaim instead",
				networksAnnotation, s.ref(), s.IPs)
		}
		if s.MAC != "" {
			if _, err := net.ParseMAC(s.MAC); err != nil {
				return nil, fmt.Errorf("%s: network %s: %w", networksAnnotation, s.ref(), err)
			}
		}
	}
	return sel, nil
}

// nadConfig is the part of a NetworkAttachmentDefinition's spec.config cozyplane reads: a single
// plugin configuration, or a configuration list whose first plugin is the one that attaches.
type nadConfig struct {
	Type    string `json:"type"`
	VPC     string `json:"vpc"`
	Plugins []struct {
		Type string `json:"type"`
		VPC  string `json:"vpc"`
	} `json:"plugins"`
}

// vpcOfNAD returns the VPC a NetworkAttachmentDefinition's spec.config attaches to. A definition for
// any other plugin is refused: with no meta-plugin in front, nothing else would ever run it.
func vpcOfNAD(ref, config string) (string, error) {
	var c nadConfig
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return "", fmt.Errorf("NetworkAttachmentDefinition %s: parse spec.config: %w", ref, err)
	}
	typ, vpc := c.Type, c.VPC
	if typ == "" && len(c.Plugins) > 0 {
		typ, vpc = c.Plugins[0].Type, c.Plugins[0].VPC
	}
	if typ != "cozyplane" {
		return "", fmt.Errorf("NetworkAttachmentDefinition %s is for plugin %q; cozyplane attaches only its own networks, and no meta-plugin runs here to attach others",
			ref, typ)
	}
	if vpc == "" {
		return "", fmt.Errorf("NetworkAttachmentDefinition %s names no vpc", ref)
	}
	return vpc, nil
}

// getNADConfig returns a NetworkAttachmentDefinition's spec.config. The plugin reads it straight
// through the REST client, so cozyplane needs neither Multus nor its client library.
var getNADConfig = func(ctx context.Context, namespace, name string) (string, error) {
	core, err := coreClient()
	if err != nil {
		return "", err
	}
	return nadConfigFrom(ctx, core.Discovery().RESTClient(), namespace, name)
}

// nadConfigFrom reads a NetworkAttachmentDefinition's spec.config through rc.
func nadConfigFrom(ctx context.Context, rc rest.Interface, namespace, name string) (string, error) {
	raw, err := rc.Get().
		AbsPath("/apis/k8s.cni.cncf.io/v1/namespaces", namespace, "network-attachment-definitions", name).
		DoRaw(ctx)
	if err != nil {
		// The discovery client decodes no API errors, so a refusal reads as
		// "unknown"; the body still carries the server's Status.
		var status metav1.Status
		if json.Unmarshal(raw, &status) == nil && status.Kind == "Status" && status.Message != "" {
			err = &apierrors.StatusError{ErrStatus: status}
		}
		if apierrors.IsNotFound(err) {
			return "", fmt.Errorf("NetworkAttachmentDefinition %s/%s not found", namespace, name)
		}
		return "", fmt.Errorf("get NetworkAttachmentDefinition %s/%s: %w", namespace, name, err)
	}
	var nad struct {
		Spec struct {
			Config string `json:"config"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &nad); err != nil {
		return "", fmt.Errorf("NetworkAttachmentDefinition %s/%s: %w", namespace, name, err)
	}
	return nad.Spec.Config, nil
}

// networkStatus is one entry of k8s.v1.cni.cncf.io/network-status.
type networkStatus struct {
	Name      string   `json:"name"`
	Interface string   `json:"interface,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	Default   bool     `json:"default,omitempty"`
	DNS       struct{} `json:"dns"`
}

// statusOf turns the CNI result of the interface named iface into its network-status entry.
func statusOf(name, iface string, result *current.Result, isDefault bool) networkStatus {
	st := networkStatus{Name: name, Interface: iface, Default: isDefault}
	ifIdx := -1
	for i, itf := range result.Interfaces {
		if itf.Name == iface && itf.Sandbox != "" {
			st.MAC, ifIdx = itf.Mac, i
			break
		}
	}
	for _, ipc := range result.IPs {
		if ipc.Interface == nil || *ipc.Interface == ifIdx || ifIdx < 0 {
			st.IPs = append(st.IPs, ipc.Address.IP.String())
		}
	}
	return st
}

// addPodNetworks attaches every network the pod selects, then reports them, eth0 first, in the pod's
// network-status. Either every interface comes up or the ADD fails with the ones already attached
// released: KubeVirt refuses to start a VM that misses one, so a partial pod is worth nothing.
func addPodNetworks(ctx context.Context, args *skel.CmdArgs, conf *NetConf, primary *current.Result, networks, podNS, podName, podUID string) (err error) {
	sel, err := parseNetworkSelections(networks, podNS)
	if err != nil {
		return err
	}
	if len(sel) == 0 {
		return nil
	}

	statuses := []networkStatus{statusOf(clusterNetworkName(conf.Name), contVethName, primary, true)}
	type attachment struct{ iface, vpc string }
	var attached []attachment
	defer func() {
		if err == nil {
			return
		}
		cctx, ccancel := cleanupContext(ctx)
		defer ccancel()
		for _, a := range attached {
			sub := *args
			sub.IfName = a.iface
			_ = delSecondary(cctx, &sub, &NetConf{VPC: a.vpc})
		}
	}()

	for _, s := range sel {
		config, err := getNADConfig(ctx, s.Namespace, s.Name)
		if err != nil {
			return err
		}
		vpc, err := vpcOfNAD(s.ref(), config)
		if err != nil {
			return err
		}
		var mac net.HardwareAddr
		if s.MAC != "" {
			mac, _ = net.ParseMAC(s.MAC) // validated by parseNetworkSelections
		}
		sub := *args
		sub.IfName = s.Interface
		res, err := attachSecondary(ctx, &sub, conf, vpc, mac, podNS, podName, podUID)
		if err != nil {
			return fmt.Errorf("network %s: %w", s.ref(), err)
		}
		attached = append(attached, attachment{s.Interface, vpc})
		statuses = append(statuses, statusOf(s.ref(), s.Interface, res, false))
	}
	return writeNetworkStatus(ctx, podNS, podName, statuses)
}

// clusterNetworkName is the name network-status gives the cluster network: the conflist's.
func clusterNetworkName(name string) string {
	if name == "" {
		return "cozyplane"
	}
	return name
}

// writeNetworkStatus sets the pod's network-status. The primary ADD owns every interface it lists,
// so the value is replaced whole rather than merged, and a pod that is already gone has nothing to show.
func writeNetworkStatus(ctx context.Context, podNS, podName string, statuses []networkStatus) error {
	if podNS == "" || podName == "" {
		return nil
	}
	value, err := json.Marshal(statuses)
	if err != nil {
		return err
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{networkStatusAnnotation: string(value)},
	}})
	if err != nil {
		return err
	}
	core, err := coreClient()
	if err != nil {
		return fmt.Errorf("write %s: %w", networkStatusAnnotation, err)
	}
	for range networkStatusAttempts {
		_, err = core.CoreV1().Pods(podNS).Patch(ctx, podName, k8stypes.MergePatchType, patch, metav1.PatchOptions{})
		if err == nil || apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) && !apierrors.IsServerTimeout(err) && !apierrors.IsTooManyRequests(err) {
			break
		}
	}
	return fmt.Errorf("write %s on pod %s/%s: %w", networkStatusAnnotation, podNS, podName, err)
}

// delPodNetworks releases the secondary interfaces the primary ADD attached, found through the
// interface label on their Ports. A claimed Port survives, as it does for eth0.
func delPodNetworks(ctx context.Context, args *skel.CmdArgs, podNS, podName, podUID string) {
	if podUID == "" && (podNS == "" || podName == "") {
		return
	}
	selector := fmt.Sprintf("%s=%s,%s=%s", labelPodNS, podNS, labelPodName, podName)
	if podUID != "" {
		selector = labelPodUID + "=" + podUID
	}
	selector += "," + sdnv1alpha1.LabelPodInterface
	client, err := sdnClient()
	if err != nil {
		return
	}
	list, err := client.SdnV1alpha1().Ports().List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return
	}
	done := map[string]bool{}
	for i := range list.Items {
		iface := list.Items[i].Labels[sdnv1alpha1.LabelPodInterface]
		if iface == "" || iface == contVethName || done[iface] {
			continue
		}
		done[iface] = true
		sub := *args
		sub.IfName = iface
		// No configuration names the VPC here, so the pod's per-VPC address map keeps the entry; the pod is
		// going away with it.
		_ = delSecondary(ctx, &sub, nil)
	}
}
