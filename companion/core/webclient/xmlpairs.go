package webclient

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"strings"
)

// xmlPairs flattens a ZTE info XML document into ParaName->ParaValue pairs.
//
// It mirrors probe.py's xml_pairs(): every element whose tag starts with "OBJ_"
// or is named "Instance" contributes the ParaName/ParaValue children found
// anywhere inside it.
func xmlPairs(data []byte) (map[string]string, error) {
	return projectPairs(data, func(string) bool { return true })
}

func identityField(k string) bool {
	switch strings.ToLower(k) {
	case "modelname", "devmodel", "productname", "model", "devtype", "boardtype", "softwarever", "softversion", "softver", "version", "swversion", "cfgversion", "hardwarever", "hardversion", "hwversion", "serialnumber", "sn", "serialno":
		return true
	}
	return false
}
func projectPairs(data []byte, allow func(string) bool) (map[string]string, error) {
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }

	type frame struct {
		name    string
		isObj   bool
		names   []string
		values  []string
		text    string
		capture bool
		inValue bool
		inName  bool
	}
	var stack []*frame
	topObj := func() *frame {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].isObj {
				return stack[i]
			}
		}
		return nil
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, errors.New("webclient: malformed info xml")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			f := &frame{name: t.Name.Local, isObj: isObjectTag(t.Name.Local)}
			if f.isObj {
				f.names, f.values = nil, nil
			}
			if obj := topObj(); obj != nil {
				switch f.name {
				case "ParaName":
					obj.inName = true
					f.capture = true
				case "ParaValue":
					obj.inValue = true
					idx := len(obj.values)
					f.capture = idx < len(obj.names) && obj.names[idx] != ""
				}
			}
			stack = append(stack, f)

		case xml.CharData:
			if len(stack) > 0 && stack[len(stack)-1].capture {
				stack[len(stack)-1].text += string(t)
			}

		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch f.name {
			case "ParaName", "ParaValue":
				if obj := topObj(); obj != nil {
					value := strings.TrimSpace(f.text)
					if f.name == "ParaName" {
						if !allow(value) {
							value = ""
						}
						obj.names = append(obj.names, value)
						obj.inName = false
					} else {
						obj.values = append(obj.values, value)
						obj.inValue = false
					}
				}
			}
			if f.isObj && len(f.names) > 0 && len(f.names) == len(f.values) {
				for i := range f.names {
					if f.names[i] != "" {
						out[f.names[i]] = f.values[i]
					}
				}
			}
		}
	}
	return out, nil
}

func isObjectTag(name string) bool {
	return name == "Instance" || strings.HasPrefix(name, "OBJ_")
}

func isPrivateLANIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() || v4.IsLoopback() || v4.IsMulticast() || v4.IsLinkLocalUnicast() {
		return false
	}
	return v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) || (v4[0] == 192 && v4[1] == 168)
}

// extractLANManagerInfo parses the stock XML returned by
// `GET /?_type=vueData&_tag=addr_manager_data` and extracts the router's own
// LAN (br0) IPv4 address from OBJ_BRGRP_ID.IPAddr and its LAN DHCP server
// state from OBJ_DHCPHOST_ID.ServerEnable.
func extractLANManagerInfo(data []byte) (lanIP string, dhcpEnabled *bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }

	type frame struct {
		name    string
		objName string
		names   []string
		values  []string
		text    string
		capture bool
	}
	var stack []*frame
	nearestObj := func() *frame {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].objName != "" {
				return stack[i]
			}
		}
		return nil
	}
	nearestInst := func() *frame {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].name == "Instance" || strings.HasPrefix(stack[i].name, "OBJ_") {
				return stack[i]
			}
		}
		return nil
	}

	for {
		tok, decErr := dec.Token()
		if decErr != nil {
			if errors.Is(decErr, io.EOF) {
				break
			}
			return "", nil, errors.New("webclient: malformed lan manager xml")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			f := &frame{name: t.Name.Local}
			if strings.HasPrefix(f.name, "OBJ_") {
				f.objName = f.name
			}
			if f.name == "ParaName" || f.name == "ParaValue" {
				if nearestInst() != nil {
					f.capture = true
				}
			}
			stack = append(stack, f)

		case xml.CharData:
			if len(stack) > 0 && stack[len(stack)-1].capture {
				stack[len(stack)-1].text += string(t)
			}

		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch f.name {
			case "ParaName":
				if inst := nearestInst(); inst != nil {
					inst.names = append(inst.names, strings.TrimSpace(f.text))
				}
			case "ParaValue":
				if inst := nearestInst(); inst != nil {
					inst.values = append(inst.values, strings.TrimSpace(f.text))
				}
			default:
				if (f.name == "Instance" || strings.HasPrefix(f.name, "OBJ_")) && len(f.names) > 0 && len(f.names) == len(f.values) {
					objName := f.objName
					if objName == "" {
						if parent := nearestObj(); parent != nil {
							objName = parent.objName
						}
					}
					for i := range f.names {
						k, v := f.names[i], f.values[i]
						switch objName {
						case "OBJ_BRGRP_ID":
							if lanIP == "" && strings.EqualFold(k, "IPAddr") {
								if ip := net.ParseIP(v).To4(); ip != nil && isPrivateLANIPv4(ip) {
									lanIP = ip.String()
								}
							}
						case "OBJ_DHCPHOST_ID":
							if dhcpEnabled == nil && strings.EqualFold(k, "ServerEnable") {
								if v == "1" {
									b := true
									dhcpEnabled = &b
								} else if v == "0" {
									b := false
									dhcpEnabled = &b
								}
							}
						}
					}
				}
			}
		}
	}
	return lanIP, dhcpEnabled, nil
}
