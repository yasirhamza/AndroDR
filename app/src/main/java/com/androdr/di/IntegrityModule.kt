package com.androdr.di

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import com.androdr.integrity.DataStoreIntegrityTracker
import com.androdr.integrity.DataStoreReleaseFloorStore
import com.androdr.integrity.IntegrityTracker
import com.androdr.integrity.ReleaseFloorStore
import com.androdr.integrity.ReleaseGate
import com.androdr.integrity.SignedReleaseVerifier
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object IntegrityModule {
    @Provides
    @Singleton
    fun provideReleaseFloorStore(dataStore: DataStore<Preferences>): ReleaseFloorStore =
        DataStoreReleaseFloorStore(dataStore)

    @Provides
    @Singleton
    fun provideIntegrityTracker(dataStore: DataStore<Preferences>): IntegrityTracker =
        DataStoreIntegrityTracker(dataStore)

    /** The feeds see the interface; Task 6's refresher injects the same singleton verifier to commit the floor. */
    @Provides
    @Singleton
    fun provideReleaseGate(verifier: SignedReleaseVerifier): ReleaseGate = verifier
}
