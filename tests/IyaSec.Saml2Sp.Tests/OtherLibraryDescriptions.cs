// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;

namespace IyaSec.WsFed;

// Look-alikes: two SignatureDescriptions with the names, namespace, KeyAlgorithm and DigestAlgorithm
// of the other C# library's, but in this test assembly, and accepting every signature. The library
// must refuse them, because they do not come from IyaSec.Saml2Sp or IyaSec.WsFedCaep.
// SharedDescriptionTests uses them.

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

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) => true;
    }
}

public sealed class MlDsa44Description : SignatureDescription
{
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

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) => true;
    }
}
