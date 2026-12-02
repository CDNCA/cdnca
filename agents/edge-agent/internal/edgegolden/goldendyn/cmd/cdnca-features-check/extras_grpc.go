package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/dyntls"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden/goldendyn"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
)

// gRPC origins: sites on an HTTPS + HTTP/2 listener whose pool reaches
// a gRPC origin in this process: grpc (h2c), grpcs verified against the
// node's system CA bundle, grpcs with trust "none" (a certificate nobody
// trusts), and grpcs verified against an untrusted certificate (refused).
// The service extras.Probe has a unary Echo and a server streaming Count;
// both answer with the :authority the origin saw and whether it came over
// TLS.

const (
	grpcEdgePort = 8443
	grpcVersion  = "0f3a0000-0000-4000-8000-0000000000d1"
	grpcPlain    = "grpc.feat.test"
	grpcCustom   = "grpcx.feat.test"
	grpcVerify   = "grpcv.feat.test"
	grpcNoVerify = "grpcn.feat.test"
	grpcBadCert  = "grpcb.feat.test"
	grpcBackend  = "backend.grpc.internal"
	streamCount  = 5
)

func describe(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	transport := "h2c"
	if p, ok := peer.FromContext(ctx); ok && p.AuthInfo != nil {
		transport = "tls"
	}
	return strings.Join(md.Get(":authority"), ",") + "|" + transport
}

var probeService = grpc.ServiceDesc{
	ServiceName: "extras.Probe",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{{MethodName: "Echo", Handler: func(_ any, ctx context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		in := &wrapperspb.StringValue{}
		if err := decode(in); err != nil {
			return nil, err
		}
		if in.Value == "missing" {
			return nil, status.Error(codes.NotFound, "extras-missing")
		}
		return wrapperspb.String(in.Value + "|" + describe(ctx)), nil
	}}},
	Streams: []grpc.StreamDesc{{StreamName: "Count", ServerStreams: true, Handler: func(_ any, stream grpc.ServerStream) error {
		in := &wrapperspb.StringValue{}
		if err := stream.RecvMsg(in); err != nil {
			return err
		}
		for index := 1; index <= streamCount; index++ {
			if err := stream.SendMsg(wrapperspb.String(fmt.Sprintf("%s#%d|%s", in.Value, index, describe(stream.Context())))); err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}}},
}

// grpcOrigin serves extras.Probe on address (TLS with certificate when given).
func grpcOrigin(address string, certificate *tls.Certificate) (*grpc.Server, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	var options []grpc.ServerOption
	if certificate != nil {
		options = append(options, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{*certificate}})))
	}
	server := grpc.NewServer(options...)
	server.RegisterService(&probeService, struct{}{})
	go func() { _ = server.Serve(listener) }()
	return server, nil
}

func grpcSite(number int, host, scheme string, port int, trust string, requestHost *edgesite.RequestHost) edgesite.Site {
	site := baseSite(number, host)
	site.Listeners = []edgesite.Listener{{Port: grpcEdgePort, AddressFamily: edgesite.FamilyIPv4, HTTP2: true,
		TLS: &edgesite.TLS{CertificateVersionID: grpcVersion, Protocols: []string{"TLSv1.2", "TLSv1.3"}}}}
	pool := &site.Origin.Pools[0]
	pool.Endpoints = []edgesite.Endpoint{{ID: "o", Scheme: scheme, Host: "127.0.0.1", Port: port, Weight: 1, TrustAnchor: trust}}
	pool.RequestHost = requestHost
	return site
}

func extrasGRPC() {
	root := *state + "/extras-grpc"
	pki, err := edgegolden.NewPKI()
	if err != nil {
		check("grpc-pki", false, "%v", err)
		return
	}
	trusted, err := pki.CAs["origin"].TLSCertificate(21, grpcVerify, grpcBadCert)
	if err != nil {
		check("grpc-certificate", false, "%v", err)
		return
	}
	untrusted, err := pki.CAs["other"].TLSCertificate(22, "untrusted.invalid")
	if err != nil {
		check("grpc-certificate", false, "%v", err)
		return
	}
	for _, origin := range []struct {
		address     string
		certificate *tls.Certificate
	}{{"127.0.0.1:19941", nil}, {"127.0.0.1:19942", &trusted}, {"127.0.0.1:19943", &untrusted}} {
		server, err := grpcOrigin(origin.address, origin.certificate)
		if err != nil {
			check("grpc-origin", false, "%s: %v", origin.address, err)
			return
		}
		defer server.Stop()
	}
	sites := []edgesite.Site{
		grpcSite(41, grpcPlain, "grpc", 19941, "", nil),
		grpcSite(42, grpcCustom, "grpc", 19941, "", &edgesite.RequestHost{Mode: edgesite.RequestHostCustom, Value: grpcBackend}),
		grpcSite(43, grpcVerify, "grpcs", 19942, "system", nil),
		grpcSite(44, grpcNoVerify, "grpcs", 19943, edgesite.TrustNone, nil),
		grpcSite(45, grpcBadCert, "grpcs", 19943, "system", nil),
	}
	systemCA := filepath.Join(root, "system-ca.pem")
	siteCA := pki.CAs["site"]
	before := func() error {
		if err := os.WriteFile(systemCA, pki.CAs["origin"].PEM, 0o644); err != nil {
			return err
		}
		chain, key, err := siteCA.Issue(41, grpcPlain, grpcCustom, grpcVerify, grpcNoVerify, grpcBadCert)
		if err != nil {
			return err
		}
		return dyntls.Pool{Root: filepath.Join(root, edgeskeleton.TLSPoolDirectory), GID: workerGID()}.PutCertificate(grpcVersion, chain, key)
	}
	n, err := startTuned(root, sites, false, nil, before, "", func(input *goldendyn.ConfigInput) {
		input.Node = &edgeskeleton.Node{SystemCABundle: systemCA}
		input.GRPC = edgeskeleton.GRPCFromSites(sites)
	})
	if err != nil {
		check("grpc-start", false, "%v", err)
		return
	}
	defer n.stop()
	roots := x509.NewCertPool()
	roots.AddCert(siteCA.Certificate)

	for _, c := range []struct {
		id, host, authority, transport string
	}{
		{"grpc-grpc", grpcPlain, grpcPlain, "h2c"},
		{"grpc-grpc-host", grpcCustom, grpcBackend, "h2c"},
		{"grpc-grpcs-verify", grpcVerify, grpcVerify, "tls"},
		{"grpc-grpcs-noverify", grpcNoVerify, grpcNoVerify, "tls"},
	} {
		conn, err := grpc.NewClient(fmt.Sprintf("passthrough:///127.0.0.1:%d", grpcEdgePort), grpc.WithAuthority(c.host),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: c.host})))
		if err != nil {
			check(c.id, false, "%v", err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out := &wrapperspb.StringValue{}
		err = conn.Invoke(ctx, "/extras.Probe/Echo", wrapperspb.String("hi"), out)
		want := "hi|" + c.authority + "|" + c.transport
		check(c.id+"-unary", err == nil && out.Value == want, "reply=%q want %q err=%v", out.Value, want, err)
		stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/extras.Probe/Count")
		var got []string
		if err == nil {
			err = stream.SendMsg(wrapperspb.String("n"))
		}
		if err == nil {
			err = stream.CloseSend()
		}
		for err == nil {
			message := &wrapperspb.StringValue{}
			if err = stream.RecvMsg(message); err == nil {
				got = append(got, message.Value)
			}
		}
		ok := err == io.EOF && len(got) == streamCount
		for index, value := range got {
			ok = ok && value == fmt.Sprintf("n#%d|%s|%s", index+1, c.authority, c.transport)
		}
		check(c.id+"-stream", ok, "received %d of %d, end=%v first=%q", len(got), streamCount, err, strings.Join(got[:min(1, len(got))], ""))
		if c.host == grpcPlain {
			err = conn.Invoke(ctx, "/extras.Probe/Echo", wrapperspb.String("missing"), out)
			check("grpc-status", status.Code(err) == codes.NotFound && status.Convert(err).Message() == "extras-missing",
				"origin's grpc-status passes through: %v", err)
		}
		cancel()
		_ = conn.Close()
	}

	// grpcs with trust "system" against a certificate the node does not trust
	conn, err := grpc.NewClient(fmt.Sprintf("passthrough:///127.0.0.1:%d", grpcEdgePort), grpc.WithAuthority(grpcBadCert),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: grpcBadCert})))
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err = conn.Invoke(ctx, "/extras.Probe/Echo", wrapperspb.String("hi"), &wrapperspb.StringValue{})
		cancel()
		_ = conn.Close()
	}
	check("grpc-grpcs-untrusted", err != nil && status.Code(err) != codes.OK, "untrusted origin certificate refused: %v", err)

	time.Sleep(200 * time.Millisecond)
	for _, line := range strings.Split(n.errorLog(), "\n") {
		if (strings.Contains(line, "[error]") || strings.Contains(line, "[crit]")) && !strings.Contains(line, "certificate verify error") {
			check("grpc-error-log", false, "%s", line)
			break
		}
	}
}
