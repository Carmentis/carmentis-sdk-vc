1. Je ne veux pas d'interface Credential,je veux que BaseCredential devienne Credential.
2. Je veux que l'on change de stratégie pour la suite du développement: je veux 
maintenant que tu développes de l'émission à la présentation et la vérification pour le 
credential sd-jwt.
3. De la même façon, je veux que les interfaces ne contiennt que des méthodes, pas de propriétés.
4. Les classes doivent contenir des propriétés privées ou protégées.
5. Pour ce qui est de la crypto (notamment les signatures), je veux une interface générique pour signer et vérifier.
Tu pourras proposer une implémentation de ces interfaces avec du JWK par exemple (quelkque chose de standard en tout cas).
Je tiens en revanche à ce que la logique d'emission et la signature en tant que telle soient séparées:
une signature sait signée et vérifier une signature, en revanche la la façon doit on encode/prépare la sigature 
doit être dans une classe à part.