// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controlplane

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/google/agentmesh/api"
	sevsnpabi "github.com/google/go-sev-guest/abi"
	sevsnppb "github.com/google/go-sev-guest/proto/sevsnp"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/go-cose"
)

func signCOSESign1(signer stdcrypto.Signer, headers cose.Headers, payload []byte, tagged bool) ([]byte, error) {
	alg, err := coseAlgorithmForPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	if headers.Protected == nil {
		headers.Protected = cose.ProtectedHeader{}
	}
	headers.Protected.SetAlgorithm(alg)
	coseSigner, err := cose.NewSigner(alg, signer)
	if err != nil {
		return nil, fmt.Errorf("create COSE signer: %w", err)
	}
	if tagged {
		return cose.Sign1(rand.Reader, coseSigner, headers, payload, nil)
	}
	return cose.Sign1Untagged(rand.Reader, coseSigner, headers, payload, nil)
}

// marshalTPM2PublicArea encodes pub and attrs into a TCG TPM 2.0 TPMT_PUBLIC
// byte stream via google/go-tpm/tpm2 with NameAlg = TPM_ALG_SHA256.
func marshalTPM2PublicArea(pub stdcrypto.PublicKey, attrs tpm2.TPMAObject) ([]byte, *tpm2.TPM2BName, error) {
	var pubArea tpm2.TPMTPublic
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var curveID tpm2.TPMECCCurve
		switch k.Curve {
		case elliptic.P256():
			curveID = tpm2.TPMECCNistP256
		case elliptic.P384():
			curveID = tpm2.TPMECCNistP384
		case elliptic.P521():
			curveID = tpm2.TPMECCNistP521
		default:
			return nil, nil, errors.New("tpm2 TPMT_PUBLIC unsupported ECDSA curve")
		}
		ecdhKey, err := k.ECDH()
		if err != nil {
			return nil, nil, fmt.Errorf("tpm2 TPMT_PUBLIC invalid ECDSA public key: %w", err)
		}
		coordLen := (k.Curve.Params().BitSize + 7) / 8
		uncomp := ecdhKey.Bytes()
		pubArea = tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgECC,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme: tpm2.TPMTECCScheme{
					Scheme:  tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
				},
				CurveID: curveID,
				KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: slices.Clone(uncomp[1 : 1+coordLen])},
				Y: tpm2.TPM2BECCParameter{Buffer: slices.Clone(uncomp[1+coordLen : 1+2*coordLen])},
			}),
		}
	case *rsa.PublicKey:
		keyBits := k.N.BitLen()
		if keyBits < 2048 || keyBits > 4096 || keyBits%8 != 0 {
			return nil, nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported RSA key size %d", keyBits)
		}
		nBytes := make([]byte, keyBits/8)
		k.N.FillBytes(nBytes)
		exp := uint32(k.E)
		if exp == 65537 {
			exp = 0
		}
		pubArea = tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgRSA,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme: tpm2.TPMTRSAScheme{
					Scheme:  tpm2.TPMAlgRSAPSS,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256}),
				},
				KeyBits:  tpm2.TPMIRSAKeyBits(keyBits),
				Exponent: exp,
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: nBytes}),
		}
	default:
		return nil, nil, fmt.Errorf("tpm2 TPMT_PUBLIC unsupported key type %T", pub)
	}
	raw, err := tpm2MarshalSafe(&pubArea)
	if err != nil {
		return nil, nil, err
	}
	name, err := tpm2.ObjectName(&pubArea)
	if err != nil {
		return nil, nil, err
	}
	return raw, name, nil
}

// BuildFIDO2HardwareEvidence creates a genuine W3C WebAuthn CBOR "packed"
// HardwareEvidence message where batchSigner (representing a shared 100k-device
// factory batch cert) attests the unique per-credential COSE_Key for hwPub.
func BuildFIDO2HardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	credID []byte,
	userVerified bool,
	batchCertChainDER [][]byte,
	batchSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	coseAlg, err := coseAlgorithmForPublicKey(batchSigner.Public())
	if err != nil {
		return nil, zero, err
	}
	cosePub, err := encodeCOSEPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	clientData, err := json.Marshal(fido2ClientData{
		Type:      "webauthn.create",
		Challenge: base64.RawURLEncoding.EncodeToString(bindingNonce),
		Origin:    "https://agentmesh.local",
	})
	if err != nil {
		return nil, zero, err
	}
	rpIDHash := sha256.Sum256([]byte("agentmesh.local"))
	flags := fido2FlagUP | fido2FlagAT
	if userVerified {
		flags |= fido2FlagUV
	}
	authData := make([]byte, 0, 55+len(credID)+len(cosePub))
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags, 0, 0, 0, 1) // flags + signCount=1
	authData = append(authData, make([]byte, 16)...)
	var credLen [2]byte
	binary.BigEndian.PutUint16(credLen[:], uint16(len(credID)))
	authData = append(authData, credLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, cosePub...)

	cdHash := sha256.Sum256(clientData)
	sig, err := signHardwarePayload(batchSigner, append(slices.Clone(authData), cdHash[:]...))
	if err != nil {
		return nil, zero, err
	}
	attObj, err := hwCBOREncMode.Marshal(webAuthnAttestationObject{
		Fmt:      "packed",
		AuthData: authData,
		AttStmt:  webAuthnPackedAttStmt{Alg: int64(coseAlg), Sig: sig, X5C: batchCertChainDER},
	})
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		Evidence: &api.HardwareEvidence_Fido2{
			Fido2: &api.FIDO2Evidence{
				AttestationObject: attObj,
				ClientDataJson:    clientData,
				CredentialId:      slices.Clone(credID),
				UserVerified:      userVerified,
			},
		},
	}, hwKeyHash, nil
}

// BuildPIVHardwareEvidence creates a genuine X.509-signed PIV HardwareEvidence.
func BuildPIVHardwareEvidence(
	bindingNonce []byte,
	pivSigner stdcrypto.Signer,
	certChainDER [][]byte,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(pivSigner.Public())
	if err != nil {
		return nil, zero, err
	}
	sig, err := signHardwarePayload(pivSigner, PIVPopPayload(bindingNonce, hwKeyHash[:]))
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		Evidence: &api.HardwareEvidence_Piv{
			Piv: &api.PIVEvidence{
				CertChainDer:        certChainDER,
				PopSignature:        sig,
				PerDeviceUniqueCert: true,
			},
		},
	}, hwKeyHash, nil
}

// BuildTPM2HardwareEvidence creates a genuine TCG TPM 2.0 TPMS_ATTEST quote
// via google/go-tpm/tpm2 bound to bindingNonce, hwSigner (certified by akSigner
// via TPM_ST_ATTEST_CERTIFY whenever distinct from akSigner), and CBOR-encoded
// non-resettable SHA-256 PCR values (0..15).
func BuildTPM2HardwareEvidence(
	bindingNonce []byte,
	hwSigner stdcrypto.Signer,
	pcrs map[uint8][sha256.Size]byte,
	ekCertChainDER [][]byte,
	akSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if hwSigner == nil || akSigner == nil {
		return nil, zero, errors.New("tpm2 hardware and attestation signers are required")
	}
	if len(pcrs) == 0 {
		return nil, zero, errors.New("tpm2 evidence requires at least one non-resettable PCR (0..15)")
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwSigner.Public())
	if err != nil {
		return nil, zero, err
	}
	indices := make([]int, 0, len(pcrs))
	for idx := range pcrs {
		if idx > 15 {
			return nil, zero, fmt.Errorf("tpm2 PCR index %d must be in non-resettable range 0..15", idx)
		}
		indices = append(indices, int(idx))
	}
	slices.Sort(indices)
	bitmap := make([]byte, 3)
	pcrHash := sha256.New()
	pcrMap := make(map[uint8][]byte, len(indices))
	for _, idx := range indices {
		bitmap[idx/8] |= 1 << (idx % 8)
		val := pcrs[uint8(idx)]
		pcrHash.Write(val[:])
		pcrMap[uint8(idx)] = slices.Clone(val[:])
	}
	pcrDigest := pcrHash.Sum(nil)
	measuredTuple := TPM2MeasuredTupleDigest(indices, pcrDigest)
	pcrsCBOR, err := hwCBOREncMode.Marshal(pcrMap)
	if err != nil {
		return nil, zero, err
	}

	attestBytes, err := tpm2MarshalSafe(&tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestQuote,
		ExtraData: tpm2.TPM2BData{Buffer: TPMQuoteBindingDigest(bindingNonce, hwKeyHash[:], measuredTuple[:])},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: bitmap}},
			},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest},
		}),
	})
	if err != nil {
		return nil, zero, err
	}
	sig, err := signHardwarePayload(akSigner, attestBytes)
	if err != nil {
		return nil, zero, err
	}

	var akPubCertify []byte
	akHash, akAlg, _, akErr := api.ComputeHardwareKeyHashFromPublicKey(akSigner.Public())
	if akErr != nil || akHash != hwKeyHash || akAlg != alg {
		publicArea, objName, err := marshalTPM2PublicArea(hwSigner.Public(), tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, SignEncrypt: true,
		})
		if err != nil {
			return nil, zero, err
		}
		certifyAttestBytes, err := tpm2MarshalSafe(&tpm2.TPMSAttest{
			Magic:     tpm2.TPMGeneratedValue,
			Type:      tpm2.TPMSTAttestCertify,
			ExtraData: tpm2.TPM2BData{Buffer: TPM2CertifyExtraData(bindingNonce, hwKeyHash[:])},
			Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *objName}),
		})
		if err != nil {
			return nil, zero, err
		}
		certifySig, err := signHardwarePayload(akSigner, certifyAttestBytes)
		if err != nil {
			return nil, zero, err
		}
		popSig, err := signHardwarePayload(hwSigner, TPMKeyCertifyPoPPayload(bindingNonce, hwKeyHash[:]))
		if err != nil {
			return nil, zero, err
		}
		akPubCertify, err = hwCBOREncMode.Marshal(tpm2KeyCertifyBundle{
			CertifyAttest: certifyAttestBytes,
			CertifySig:    certifySig,
			KeyPoPSig:     popSig,
			PublicArea:    publicArea,
		})
		if err != nil {
			return nil, zero, err
		}
	}

	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(measuredTuple[:]),
		Evidence: &api.HardwareEvidence_Tpm2{
			Tpm2: &api.TPM2Evidence{
				AkPub:          akPubCertify,
				QuoteAttest:    attestBytes,
				QuoteSignature: sig,
				EkCertChain:    ekCertChainDER,
				PcrsCbor:       pcrsCBOR,
			},
		},
	}, hwKeyHash, nil
}

// BuildSEVSNPHardwareEvidence creates a signed 1184-byte AMD SEV-SNP ABI
// ATTESTATION_REPORT via google/go-sev-guest/abi signed with an ECDSA P-384 VCEK.
func BuildSEVSNPHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	measurement48 []byte,
	vmpl uint32,
	debugBit bool,
	vcekChainDER [][]byte,
	vcekSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(measurement48) != sevsnpabi.MeasurementSize || api.IsAllZeroBytes(measurement48) {
		return nil, zero, fmt.Errorf("sev_snp measurement must be %d non-zero bytes", sevsnpabi.MeasurementSize)
	}
	ecPub, ok := vcekSigner.Public().(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P384() {
		return nil, zero, errors.New("sev_snp VCEK signer must be an ECDSA P-384 key")
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := SEVSNPMeasuredTupleDigest(measurement48)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	z := func(n int) []byte { return make([]byte, n) }
	report, err := sevsnpabi.ReportToAbiBytes(&sevsnppb.Report{
		Version:         sevsnpabi.ReportVersion2,
		Policy:          sevsnpabi.SnpPolicyToBytes(sevsnpabi.SnpPolicy{Debug: debugBit}),
		FamilyId:        z(sevsnpabi.FamilyIDSize),
		ImageId:         z(sevsnpabi.ImageIDSize),
		Vmpl:            vmpl,
		SignatureAlgo:   sevsnpabi.SignEcdsaP384Sha384,
		ReportData:      slices.Clone(reportData[:]),
		Measurement:     slices.Clone(measurement48),
		HostData:        z(sevsnpabi.HostDataSize),
		IdKeyDigest:     z(sevsnpabi.IDKeyDigestSize),
		AuthorKeyDigest: z(sevsnpabi.AuthorKeyDigestSize),
		ReportId:        z(sevsnpabi.ReportIDSize),
		ReportIdMa:      z(sevsnpabi.ReportIDMASize),
		ChipId:          z(sevsnpabi.ChipIDSize),
		Signature:       z(sevsnpabi.SignatureSize),
	})
	if err != nil {
		return nil, zero, fmt.Errorf("marshal sev_snp ABI report: %w", err)
	}
	digest := sha512.Sum384(sevsnpabi.SignedComponent(report))
	sigDER, err := vcekSigner.Sign(rand.Reader, digest[:], stdcrypto.SHA384)
	if err != nil {
		return nil, zero, err
	}
	var parsedSig ecdsaDERSig
	if rest, err := asn1.Unmarshal(sigDER, &parsedSig); err != nil || len(rest) != 0 || parsedSig.R == nil || parsedSig.S == nil {
		return nil, zero, errors.New("sev_snp VCEK signer produced malformed ECDSA signature")
	}
	if err := sevsnpabi.SetSignature(parsedSig.R, parsedSig.S, report); err != nil {
		return nil, zero, err
	}
	vmplCopy := vmpl
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence: &api.HardwareEvidence_SevSnp{
			SevSnp: &api.SEVSNPEvidence{
				AttestationReport: report,
				VcekCertChain:     vcekChainDER,
				Vmpl:              &vmplCopy,
			},
		},
	}, hwKeyHash, nil
}

type ecdsaDERSig struct {
	R, S *big.Int
}

func signRawECDSAP256(signer stdcrypto.Signer, msg []byte) ([]byte, error) {
	ecPub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, errors.New("tdx signer must be an ECDSA P-256 key")
	}
	digest := sha256.Sum256(msg)
	derSig, err := signer.Sign(rand.Reader, digest[:], stdcrypto.SHA256)
	if err != nil {
		return nil, err
	}
	var parsed ecdsaDERSig
	if rest, err := asn1.Unmarshal(derSig, &parsed); err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, errors.New("malformed ECDSA P-256 signature")
	}
	raw := make([]byte, 64)
	parsed.R.FillBytes(raw[:32])
	parsed.S.FillBytes(raw[32:])
	return raw, nil
}

// BuildTDXHardwareEvidence creates a genuine Intel TDX DCAP Quote v4 binary
// blob via google/go-tdx-guest/abi, using an ephemeral P-256 attestation key
// bound to a QE report signed by the PCK leaf key (quoteSigner) and carrying
// the PEM-encoded 3-cert PCK chain ([leaf, intermediate, root]).
func BuildTDXHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	mrtd48 []byte,
	rtmrs192 []byte,
	debugBit bool,
	splitL1Claim bool,
	certChainDER [][]byte,
	quoteSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(mrtd48) != tdxabi.MrTdSize || api.IsAllZeroBytes(mrtd48) {
		return nil, zero, fmt.Errorf("tdx MRTD must be %d non-zero bytes", tdxabi.MrTdSize)
	}
	if len(certChainDER) != 3 {
		return nil, zero, fmt.Errorf("tdx QuoteV4 requires 3-certificate PCK chain (leaf, intermediate, root), got %d", len(certChainDER))
	}
	rtmrBuf := make([]byte, tdxRTMRLen)
	if len(rtmrs192) != 0 {
		if len(rtmrs192) != tdxRTMRLen {
			return nil, zero, fmt.Errorf("tdx RTMR[0..3] must be empty or %d bytes", tdxRTMRLen)
		}
		copy(rtmrBuf, rtmrs192)
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := TDXMeasuredTupleDigest(mrtd48, rtmrBuf)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	z := func(n int) []byte { return make([]byte, n) }

	tdAttrs := z(tdxabi.TdAttributesSize)
	if debugBit {
		binary.LittleEndian.PutUint64(tdAttrs, tdxAttributesDebug)
	}
	hdr := &tdxpb.Header{
		Version: tdxabi.QuoteVersionV4, AttestationKeyType: tdxabi.AttestationKeyType, TeeType: tdxabi.TeeTDX,
		PceSvn: z(2), QeSvn: z(2), QeVendorId: z(tdxabi.QeVendorIDSize), UserData: z(20),
	}
	body := &tdxpb.TDQuoteBody{
		TeeTcbSvn: z(tdxabi.TeeTcbSvnSize), MrSeam: z(tdxabi.MrSeamSize), MrSignerSeam: z(48),
		SeamAttributes: z(8), TdAttributes: tdAttrs, Xfam: z(tdxabi.XfamSize),
		MrTd: slices.Clone(mrtd48), MrConfigId: z(tdxabi.MrConfigIDSize),
		MrOwner: z(tdxabi.MrOwnerSize), MrOwnerConfig: z(tdxabi.MrOwnerConfigSize),
		Rtmrs:      [][]byte{slices.Clone(rtmrBuf[0:48]), slices.Clone(rtmrBuf[48:96]), slices.Clone(rtmrBuf[96:144]), slices.Clone(rtmrBuf[144:192])},
		ReportData: slices.Clone(reportData[:]),
	}
	hdrBytes, err := tdxabi.HeaderToAbiBytes(hdr)
	if err != nil {
		return nil, zero, err
	}
	bodyBytes, err := tdxabi.TdQuoteBodyToAbiBytes(body)
	if err != nil {
		return nil, zero, err
	}
	akKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, zero, err
	}
	akECDH, err := akKey.PublicKey.ECDH()
	if err != nil {
		return nil, zero, err
	}
	akPub64 := slices.Clone(akECDH.Bytes()[1:])
	quoteSig, err := signRawECDSAP256(akKey, append(hdrBytes, bodyBytes...))
	if err != nil {
		return nil, zero, err
	}

	qeReportData := z(tdxabi.ReportDataSize)
	akDigest := sha256.Sum256(akPub64)
	copy(qeReportData[:32], akDigest[:])
	qeReport := &tdxpb.EnclaveReport{
		CpuSvn: z(16), MiscSelect: 0, Reserved1: z(28),
		Attributes: slices.Clone(intelTDQEAttributes[:]),
		MrEnclave:  z(32), Reserved2: z(32),
		MrSigner:  slices.Clone(intelTDQEMRSigner[:]),
		Reserved3: z(96), IsvProdId: intelTDQEISVProdID, IsvSvn: 4,
		Reserved4: z(60), ReportData: qeReportData,
	}
	qeReportBytes, err := tdxabi.EnclaveReportToAbiBytes(qeReport)
	if err != nil {
		return nil, zero, err
	}
	qeSig, err := signRawECDSAP256(quoteSigner, qeReportBytes)
	if err != nil {
		return nil, zero, err
	}

	var pckPEM bytes.Buffer
	for _, der := range certChainDER {
		if err := pem.Encode(&pckPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, zero, err
		}
	}
	pckChainBytes := pckPEM.Bytes()
	certDataSize := uint32(len(qeReportBytes) + len(qeSig) + 2 + 6 + len(pckChainBytes))
	quoteBytes, err := tdxabi.QuoteToAbiBytes(&tdxpb.QuoteV4{
		Header:         hdr,
		TdQuoteBody:    body,
		SignedDataSize: uint32(len(quoteSig) + len(akPub64) + 6 + int(certDataSize)),
		SignedData: &tdxpb.Ecdsa256BitQuoteV4AuthData{
			Signature: quoteSig, EcdsaAttestationKey: akPub64,
			CertificationData: &tdxpb.CertificationData{
				CertificateDataType: 6, Size: certDataSize,
				QeReportCertificationData: &tdxpb.QEReportCertificationData{
					QeReport: qeReport, QeReportSignature: qeSig,
					QeAuthData: &tdxpb.QeAuthData{ParsedDataSize: 0, Data: []byte{}},
					PckCertificateChainData: &tdxpb.PCKCertificateChainData{
						CertificateDataType: 5, Size: uint32(len(pckChainBytes)), PckCertChain: pckChainBytes,
					},
				},
			},
		},
	})
	if err != nil {
		return nil, zero, fmt.Errorf("marshal tdx QuoteV4: %w", err)
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence:       &api.HardwareEvidence_Tdx{Tdx: &api.TDXEvidence{Quote: quoteBytes, SplitL1Mode: splitL1Claim}},
	}, hwKeyHash, nil
}

// BuildNitroHardwareEvidence creates a genuine RFC 9052 COSE_Sign1 AWS Nitro
// Enclave attestation document signed by nsmSigner.
func BuildNitroHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	moduleID string,
	pcr0, pcr1, pcr2 []byte,
	certChainDER [][]byte,
	nsmSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(certChainDER) == 0 {
		return nil, zero, errors.New("nitro certificate chain is required")
	}
	if len(pcr0) != nitroPCRDigestLen || len(pcr1) != nitroPCRDigestLen || len(pcr2) != nitroPCRDigestLen {
		return nil, zero, errors.New("nitro PCR0..PCR2 must each be 48 bytes")
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := NitroMeasuredTupleDigest(pcr0, pcr1, pcr2)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	payload, err := hwCBOREncMode.Marshal(nitroAttestationDoc{
		ModuleID:    moduleID,
		Timestamp:   uint64(time.Now().UTC().UnixMilli()),
		Digest:      "SHA384",
		PCRs:        map[uint][]byte{0: slices.Clone(pcr0), 1: slices.Clone(pcr1), 2: slices.Clone(pcr2)},
		Certificate: slices.Clone(certChainDER[0]),
		CABundle:    certChainDER[1:],
		UserData:    slices.Clone(reportData[:]),
		Nonce:       slices.Clone(bindingNonce),
	})
	if err != nil {
		return nil, zero, err
	}
	docBytes, err := signCOSESign1(nsmSigner, cose.Headers{}, payload, false)
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence:       &api.HardwareEvidence_Nitro{Nitro: &api.NitroEvidence{CoseSign1Doc: docBytes}},
	}, hwKeyHash, nil
}

// BuildOpenDICEHardwareEvidence creates a genuine RFC 9052 tagged COSE_Sign1
// Open Profile for DICE attestation certificate carrying x5chain and CBOR CWT
// claims (-4670545 code_hash, -4670548 report_data, -4670551 mode).
func BuildOpenDICEHardwareEvidence(
	bindingNonce []byte,
	hwPub stdcrypto.PublicKey,
	codeHash []byte,
	mode byte,
	certChainDER [][]byte,
	diceSigner stdcrypto.Signer,
) (*api.HardwareEvidence, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(certChainDER) == 0 {
		return nil, zero, errors.New("open_dice certificate chain is required")
	}
	if !validOpenDICECodeHashLen(len(codeHash)) || api.IsAllZeroBytes(codeHash) {
		return nil, zero, errors.New("open_dice code_hash must be 32, 48, or 64 non-zero bytes")
	}
	hwKeyHash, alg, canonicalPub, err := api.ComputeHardwareKeyHashFromPublicKey(hwPub)
	if err != nil {
		return nil, zero, err
	}
	tupleDigest := OpenDICEMeasuredTupleDigest(codeHash)
	reportData := ExecTupleReportData(bindingNonce, tupleDigest[:], hwKeyHash[:])
	payload, err := hwCBOREncMode.Marshal(openDICEPayload{
		CodeHash:   slices.Clone(codeHash),
		ReportData: slices.Clone(reportData[:]),
		Mode:       []byte{mode},
	})
	if err != nil {
		return nil, zero, err
	}
	x5c := make([]any, len(certChainDER))
	for i, c := range certChainDER {
		x5c[i] = slices.Clone(c)
	}
	headers := cose.Headers{Protected: cose.ProtectedHeader{cose.HeaderLabelX5Chain: x5c}}
	bccBytes, err := signCOSESign1(diceSigner, headers, payload, true)
	if err != nil {
		return nil, zero, err
	}
	return &api.HardwareEvidence{
		BindingNonce:   slices.Clone(bindingNonce),
		HwPublicKey:    canonicalPub,
		HwKeyAlgorithm: alg,
		TupleDigest:    slices.Clone(tupleDigest[:]),
		Evidence:       &api.HardwareEvidence_OpenDice{OpenDice: &api.OpenDICEEvidence{BccCbor: bccBytes}},
	}, hwKeyHash, nil
}
