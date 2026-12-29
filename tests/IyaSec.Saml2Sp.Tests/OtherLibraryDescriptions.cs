// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;

namespace IyaSec.WsFed;

// A minimal copy, in the other C# library's namespace, of two of its SignatureDescriptions in the
// shape the two libraries share (XmlSignatureDescriptions): what CryptoConfig would hold if both
// libraries ran in one process and the other one registered last. SharedDescriptionTests uses it.

public sealed class EcdsaSha256Description : SignatureDescription
{
    public EcdsaSha256Description()
    {
        KeyAlgorithm = typeof(ECDsa).AssemblyQualifiedName;
        DigestAlgorithm = HashAlgorithmName.SHA256.Name;
    }

    public override HashAlgorithm CreateDigest() => SHA256.Create();

    public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new Check((ECDsa)key);

    sealed class Check : AsymmetricSignatureDeformatter
    {
        ECDsa key;

        internal Check(ECDsa key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = (ECDsa)key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) =>
            key.VerifyHash(rgbHash, rgbSignature, rgbSignature.Length == 2 * ((key.KeySize + 7) / 8)
                ? DSASignatureFormat.IeeeP1363FixedFieldConcatenation
                : DSASignatureFormat.Rfc3279DerSequence);
    }
}

public sealed class MlDsa44Description : SignatureDescription
{
    const string Uri = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";

    public MlDsa44Description()
    {
        KeyAlgorithm = typeof(DSA).AssemblyQualifiedName;
        DigestAlgorithm = "message";
    }

    public override HashAlgorithm CreateDigest() => new Message();

    public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new Check(key);

    sealed class Message : HashAlgorithm
    {
        MemoryStream buffer = new();

        public override void Initialize() => buffer = new MemoryStream();

        protected override void HashCore(byte[] array, int ibStart, int cbSize) => buffer.Write(array, ibStart, cbSize);

        protected override byte[] HashFinal() => buffer.ToArray();
    }

    sealed class Check : AsymmetricSignatureDeformatter
    {
        AsymmetricAlgorithm key;

        internal Check(AsymmetricAlgorithm key) => this.key = key;

        public override void SetKey(AsymmetricAlgorithm key) => this.key = key;

        public override void SetHashAlgorithm(string strName)
        {
        }

        // The other library's code is the same file as this one's; this one's verifier stands in for it.
        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) =>
            IyaSec.Saml.SignatureAlgorithms.VerifyXmlSpki(Uri, key.ExportSubjectPublicKeyInfo(), rgbHash, rgbSignature);
    }
}
